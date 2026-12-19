package bunker

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/state"
	"github.com/tinfoilsh/confidential-agent-monitor/client/vm"
)

const (
	mebibyte      = 1 << 20
	gibibyte      = 1 << 30
	maxAssetBytes = 4 * gibibyte
	assetScheme   = "https"
	assetTimeout  = 20 * time.Second
	rangeBytes    = mebibyte
	rangeWorkers  = 8
	rangeAttempts = 3
	maxRedirects  = 10

	rangeHeader        = "Range"
	acceptRangesHeader = "Accept-Ranges"
	contentRangeHeader = "Content-Range"
	rangeUnit          = "bytes"
	rangeRequest       = rangeUnit + "=%d-%d"
	rangeAnswer        = rangeUnit + " %d-%d/%d"

	buildTimeout = 1200 * time.Second
	diskTimeout  = 300 * time.Second
	blockBytes   = 4096
	// A guest disk holds its files and a quarter more, 64 MiB of room and 1024 spare inodes.
	diskSpareShare = 4
	diskSlack      = 64 * mebibyte
	spareInodes    = 1024
	diskFilesystem = "ext4"
	ext4Features   = "^orphan_file,^metadata_csum_seed"
)

// pinnedImage is the guest image for this machine's architecture.
func pinnedImage() (vm.Asset, error) {
	if image := vm.Assets().Systems[arch()].Image; image != nil {
		return *image, nil
	}
	return vm.Asset{}, fmt.Errorf("no bunker image is pinned for %s; build one with dev/vm-artifacts", arch())
}

func pinnedKernel() (vm.Asset, error) {
	if kernel := vm.Assets().Systems[arch()].Kernel; kernel != nil {
		return *kernel, nil
	}
	return vm.Asset{}, fmt.Errorf("no bunker kernel is pinned for %s; build one with dev/vm-artifacts", arch())
}

// cache is where this user's bunkers keep what they share: the pinned assets and what is built from them.
func (h host) cache() (string, error) {
	home, _ := h.variable(homeVariable)
	if home == "" {
		return "", errors.New("HOME must name your home directory, which holds the bunker cache")
	}
	return filepath.Join(home, cacheDirectory), nil
}

func digest(name string) (string, error) {
	file, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// patient is a connection to an asset server, which may take no longer than limit to send or to take more data.
type patient struct {
	net.Conn
	limit time.Duration
}

func (c patient) Read(data []byte) (int, error) {
	c.SetReadDeadline(time.Now().Add(c.limit))
	return c.Conn.Read(data)
}

func (c patient) Write(data []byte) (int, error) {
	c.SetWriteDeadline(time.Now().Add(c.limit))
	return c.Conn.Write(data)
}

// assetClient fetches assets over HTTPS only, through the proxy of the process's environment if it names one. Each
// wait for a server, to connect, to answer and to send more, is limited to timeout.
func assetClient(timeout time.Duration) *http.Client {
	dialer := net.Dialer{Timeout: timeout}
	return &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, MaxIdleConnsPerHost: rangeWorkers, DisableCompression: true,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				connection, err := dialer.DialContext(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return patient{connection, timeout}, nil
			}},
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if request.URL.Scheme != assetScheme {
				return errors.New("VM assets require HTTPS")
			}
			if len(via) >= maxRedirects {
				return fmt.Errorf("stopped after %d redirects", maxRedirects)
			}
			return nil
		},
	}
}

// request asks for an asset, or for the bytes of it that byteRange names. Any answer but success is an error.
func request(ctx context.Context, client *http.Client, method, address, byteRange string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, method, address, nil)
	if err != nil {
		return nil, err
	}
	if byteRange != "" {
		request.Header.Set(rangeHeader, byteRange)
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		response.Body.Close()
		return nil, fmt.Errorf("HTTP Error %d: %s", response.StatusCode, http.StatusText(response.StatusCode))
	}
	return response, nil
}

// download saves the asset at address to destination, and fails unless its SHA-256 is expected.
func download(ctx context.Context, client *http.Client, address, destination, expected string) error {
	if location, err := url.Parse(address); err != nil || location.Scheme != assetScheme {
		return errors.New("VM assets require HTTPS")
	}
	head, err := request(ctx, client, http.MethodHead, address, "")
	if err != nil {
		return err
	}
	head.Body.Close()
	size := head.ContentLength
	if size <= 0 || size > maxAssetBytes {
		return fmt.Errorf("VM asset must have a known size of at most %d GiB", maxAssetBytes/gibibyte)
	}
	output, err := os.Create(destination)
	if err != nil {
		return err
	}
	if head.Header.Get(acceptRangesHeader) == rangeUnit {
		err = downloadRanges(ctx, client, address, output, size)
	} else {
		err = downloadWhole(ctx, client, address, output, size)
	}
	if closing := output.Close(); err == nil {
		err = closing
	}
	if err != nil {
		return err
	}
	if sum, err := digest(destination); err != nil {
		return err
	} else if sum != expected {
		return errors.New("VM asset checksum mismatch: " + filepath.Base(destination))
	}
	return nil
}

// downloadRanges fetches an asset in parallel pieces. The first failure ends the others.
func downloadRanges(ctx context.Context, client *http.Client, address string, output *os.File, size int64) error {
	if err := output.Truncate(size); err != nil {
		return err
	}
	ctx, fail := context.WithCancelCause(ctx)
	defer fail(nil)
	starts := make(chan int64)
	var workers sync.WaitGroup
	for range rangeWorkers {
		workers.Go(func() {
			for start := range starts {
				for attempt := 1; ; attempt++ {
					again, err := fetchRange(ctx, client, address, output, start, min(start+rangeBytes, size)-1, size)
					if err == nil {
						break
					}
					if !again || attempt == rangeAttempts || ctx.Err() != nil {
						fail(err)
						return
					}
				}
			}
		})
	}
	for start := int64(0); start < size && ctx.Err() == nil; start += rangeBytes {
		select {
		case starts <- start:
		case <-ctx.Done():
		}
	}
	close(starts)
	workers.Wait()
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	return nil
}

// fetchRange writes the bytes from start to end of an asset of size bytes into output. again reports that the server
// could not be reached or heard to the end, which another attempt may cure; a wrong answer is final.
func fetchRange(ctx context.Context, client *http.Client, address string, output *os.File, start, end, size int64) (again bool, err error) {
	response, err := request(ctx, client, http.MethodGet, address, fmt.Sprintf(rangeRequest, start, end))
	if err != nil {
		return true, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusPartialContent || response.Header.Get(contentRangeHeader) != fmt.Sprintf(rangeAnswer, start, end, size) {
		return false, errors.New("asset server returned an invalid byte range")
	}
	length := end - start + 1
	// One byte more than the range shows a server that sends too much.
	data, err := io.ReadAll(io.LimitReader(response.Body, length+1))
	if err != nil {
		return true, err
	}
	if int64(len(data)) != length {
		return false, errors.New("asset download ended before the full byte range")
	}
	_, err = output.WriteAt(data, start)
	return false, err
}

func downloadWhole(ctx context.Context, client *http.Client, address string, output *os.File, size int64) error {
	response, err := request(ctx, client, http.MethodGet, address, "")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	written, err := io.Copy(output, io.LimitReader(response.Body, size+1))
	if written > size {
		return errors.New("VM asset exceeded its declared size")
	}
	return err
}

// fetch returns the verified local copy of a pinned asset, fetching it once.
func (h host) fetch(ctx context.Context, asset vm.Asset) (string, error) {
	cache, err := h.cache()
	if err != nil {
		return "", err
	}
	local := filepath.Join(cache, artifactsDirectory, asset.SHA256)
	if _, err := os.Stat(local); err == nil {
		return local, nil
	}
	if err := os.MkdirAll(filepath.Dir(local), privateDirectory); err != nil {
		return "", err
	}
	// Each download has a file of its own, so that two launches do not write over each other.
	file, err := os.CreateTemp(filepath.Dir(local), asset.SHA256+".*"+partialSuffix)
	if err != nil {
		return "", err
	}
	file.Close()
	partial := file.Name()
	defer os.Remove(partial)
	address := vm.Assets().Location(asset)
	fmt.Fprintln(os.Stderr, "Downloading "+path.Base(address)+"...")
	client := assetClient(assetTimeout)
	defer client.CloseIdleConnections()
	if err := download(ctx, client, address, partial, asset.SHA256); err != nil {
		return "", err
	}
	return local, os.Rename(partial, local)
}

// derived caches build(asset, temporary) beside the pinned asset it comes from.
func (h host) derived(ctx context.Context, asset vm.Asset, suffix string, build func(ctx context.Context, source, target string) error) (string, error) {
	cache, err := h.cache()
	if err != nil {
		return "", err
	}
	built := filepath.Join(cache, artifactsDirectory, asset.SHA256+suffix)
	if _, err := os.Stat(built); err == nil {
		return built, nil
	}
	source, err := h.fetch(ctx, asset)
	if err != nil {
		return "", err
	}
	partial := built + partialSuffix
	os.RemoveAll(partial)
	if err := build(ctx, source, partial); err != nil {
		return "", err
	}
	return built, os.Rename(partial, built)
}

// archive reads a tar file compressed with gzip.
type archive struct {
	*tar.Reader
	file *os.File
}

func openArchive(name string) (*archive, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	unpacked, err := gzip.NewReader(file)
	if err != nil {
		file.Close()
		return nil, err
	}
	return &archive{tar.NewReader(unpacked), file}, nil
}

func (a *archive) Close() error { return a.file.Close() }

// extractFirecracker takes the Firecracker binary out of its release archive.
func extractFirecracker(_ context.Context, source, target string) error {
	release, err := openArchive(source)
	if err != nil {
		return err
	}
	defer release.Close()
	member := vm.Assets().Firecracker.Member
	for {
		header, err := release.Next()
		if err == io.EOF {
			return fmt.Errorf("Firecracker release has no member %s", member)
		}
		if err != nil {
			return err
		}
		if header.Name != member {
			continue
		}
		if header.Typeflag != tar.TypeReg {
			return errors.New("Firecracker release member is not a regular file")
		}
		binary, err := io.ReadAll(release)
		if err != nil {
			return err
		}
		if err := state.Write(target, binary); err != nil {
			return err
		}
		return os.Chmod(target, privateProgram)
	}
}

// untar unpacks the guest image as a tree that bubblewrap bunkers share.
func (h host) untar(ctx context.Context, source, target string) error {
	if err := os.Mkdir(target, privateDirectory); err != nil {
		return err
	}
	_, err := h.run(ctx, buildTimeout, nil, tarProgram, "-xzpf", source, "-C", target)
	return err
}

// treeSizes lists the size of every entry of source, a directory or a tarball.
func treeSizes(source string) ([]int64, error) {
	info, err := os.Stat(source)
	if err != nil {
		return nil, err
	}
	var sizes []int64
	if info.IsDir() {
		err := filepath.WalkDir(source, func(name string, entry fs.DirEntry, err error) error {
			if err != nil || name == source {
				return err
			}
			info, err := entry.Info()
			if err == nil {
				sizes = append(sizes, info.Size())
			}
			return err
		})
		return sizes, err
	}
	tarball, err := openArchive(source)
	if err != nil {
		return nil, err
	}
	defer tarball.Close()
	for {
		header, err := tarball.Next()
		if err == io.EOF {
			return sizes, nil
		}
		if err != nil {
			return nil, err
		}
		if header.Typeflag != tar.TypeXGlobalHeader {
			sizes = append(sizes, header.Size)
		}
	}
}

// diskBytes is the size of a guest disk for entries of these sizes.
func diskBytes(sizes []int64) int64 {
	var blocks int64
	for _, size := range sizes {
		blocks += (size + blockBytes - 1) / blockBytes
	}
	return blocks*blockBytes + blocks*blockBytes/diskSpareShare + diskSlack
}

// allocate makes an owner-only sparse file of size bytes.
func allocate(name string, size int64) error {
	file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, privateFile)
	if err != nil {
		return err
	}
	if err = file.Chmod(privateFile); err == nil {
		err = file.Truncate(size)
	}
	if closing := file.Close(); err == nil {
		err = closing
	}
	return err
}

// ext4 writes a guest disk holding source's tree, a directory or tarball.
func (h host) ext4(ctx context.Context, source, disk string) error {
	sizes, err := treeSizes(source)
	if err != nil {
		return err
	}
	if err := allocate(disk, diskBytes(sizes)); err != nil {
		return err
	}
	_, err = h.run(ctx, buildTimeout, nil, mke2fsProgram, "-q", "-t", diskFilesystem, "-F", "-b", strconv.Itoa(blockBytes),
		"-N", strconv.Itoa(len(sizes)+spareInodes), "-O", ext4Features, "-d", source, disk)
	if info, statErr := os.Stat(source); err != nil && ctx.Err() == nil && statErr == nil && !info.IsDir() {
		// Only a recent mke2fs reads an archive, and it loads libarchive to do so.
		err = fmt.Errorf("%w\nMaking a disk from the image takes mke2fs of e2fsprogs 1.47.1 or later, and libarchive", err)
	}
	return err
}

// imageDisk is the pinned image as a guest disk that every VM bunker shares read-only.
func (h host) imageDisk(ctx context.Context) (string, error) {
	image, err := pinnedImage()
	if err != nil {
		return "", err
	}
	cache, err := h.cache()
	if err != nil {
		return "", err
	}
	unlock, err := state.Lock(filepath.Join(cache, imageLockFile))
	if err != nil {
		return "", err
	}
	defer unlock()
	return h.derived(ctx, image, diskSuffix, h.ext4)
}

// prepareDisk makes the bunker's own disk of gib GiB unless it has one.
func (h host) prepareDisk(ctx context.Context, directory string, gib int) error {
	disk := filepath.Join(directory, stateDiskFile)
	if info, err := os.Lstat(disk); err == nil {
		if !state.OwnerOnly(info) {
			return errors.New("VM disk must be an owner-only regular file")
		}
		return nil
	}
	partial := filepath.Join(directory, partialDiskFile)
	defer os.Remove(partial)
	if err := allocate(partial, int64(gib)*gibibyte); err != nil {
		return err
	}
	if _, err := h.run(ctx, diskTimeout, nil, mke2fsProgram, "-q", "-t", diskFilesystem, "-O", ext4Features, partial); err != nil {
		return err
	}
	return os.Rename(partial, disk)
}
