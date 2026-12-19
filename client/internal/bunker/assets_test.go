package bunker

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/client/vm"
)

// tarball builds a compressed tar file of entries, each a name and its content; a name ending in a slash is a
// directory.
func tarball(t *testing.T, entries ...[2]string) []byte {
	t.Helper()
	var data bytes.Buffer
	archive := tar.NewWriter(&data)
	for _, entry := range entries {
		header := &tar.Header{Name: entry[0], Mode: 0o755, Size: int64(len(entry[1])), Typeflag: tar.TypeReg}
		switch {
		case strings.HasSuffix(entry[0], "/"):
			header.Typeflag = tar.TypeDir
		case strings.HasPrefix(entry[1], "->"):
			header.Typeflag, header.Linkname, header.Size = tar.TypeSymlink, entry[1][2:], 0
		}
		if err := archive.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if header.Size > 0 {
			archive.Write([]byte(entry[1]))
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	var packed bytes.Buffer
	writer := gzip.NewWriter(&packed)
	writer.Write(data.Bytes())
	writer.Close()
	return packed.Bytes()
}

func TestGuestDiskFitsItsTree(t *testing.T) {
	// Each entry takes whole 4096-byte blocks; the disk has a quarter more, and 64 MiB.
	if got := diskBytes([]int64{1, 4096, 4097, 0}); got != 67129344 {
		t.Fatalf("disk = %d bytes", got)
	}
	if got := diskBytes(nil); got != 64<<20 {
		t.Fatalf("empty disk = %d bytes", got)
	}

	tree := t.TempDir()
	write(t, filepath.Join(tree, "small"), "x")
	write(t, filepath.Join(tree, "nested", "large"), strings.Repeat("x", 5000))
	if err := os.Symlink("small", filepath.Join(tree, "link")); err != nil {
		t.Fatal(err)
	}
	sizes, err := treeSizes(tree)
	if err != nil {
		t.Fatal(err)
	}
	// Every entry below the root counts, as mke2fs gives each an inode: two files, a directory and a link.
	directory, err := os.Lstat(filepath.Join(tree, "nested"))
	if err != nil {
		t.Fatal(err)
	}
	want := []int64{1, int64(len("small")), 5000, directory.Size()}
	slices.Sort(want)
	if slices.Sort(sizes); !slices.Equal(sizes, want) {
		t.Fatalf("sizes = %v, want %v", sizes, want)
	}

	image := filepath.Join(t.TempDir(), "image.tar.gz")
	entries := [][2]string{{"./", ""}, {"./etc/", ""}, {"./etc/hostname", "bunker\n"}, {"./bin/sh", strings.Repeat("x", 9000)}, {"./bin/ash", "->sh"}}
	if err := os.WriteFile(image, tarball(t, entries...), 0o600); err != nil {
		t.Fatal(err)
	}
	sizes, err = treeSizes(image)
	if want := []int64{0, 0, 7, 9000, 0}; err != nil || !slices.Equal(sizes, want) {
		t.Fatalf("sizes = %v, %v, want %v", sizes, err, want)
	}
	if got := diskBytes(sizes); got != (1+3)*4096*5/4+64<<20 {
		t.Fatalf("disk = %d bytes", got)
	}
	for _, unreadable := range []string{filepath.Join(tree, "absent"), filepath.Join(tree, "small")} {
		if _, err := treeSizes(unreadable); err == nil {
			t.Fatalf("measured %s, which is no tree", unreadable)
		}
	}
}

func TestFirecrackerComesOutOfItsRelease(t *testing.T) {
	member := vm.Assets().Firecracker.Member
	directory := t.TempDir()
	release, target := filepath.Join(directory, "release.tgz"), filepath.Join(directory, "firecracker.bin")
	archive := tarball(t, [2]string{filepath.Dir(member) + "/", ""}, [2]string{member + ".debug", "symbols"}, [2]string{member, "\x7fELF firecracker"})
	if err := os.WriteFile(release, archive, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := extractFirecracker(context.Background(), release, target); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(target); err != nil || info.Mode() != 0o700 || read(t, target) != "\x7fELF firecracker" {
		t.Fatalf("binary = %v, %v", info, err)
	}

	for want, entry := range map[string][2]string{
		"Firecracker release member is not a regular file": {member, "->/bin/sh"},
		"Firecracker release has no member " + member:      {member + ".debug", "symbols"},
	} {
		if err := os.WriteFile(release, tarball(t, entry), 0o600); err != nil {
			t.Fatal(err)
		}
		wantError(t, extractFirecracker(context.Background(), release, filepath.Join(directory, "other.bin")), want)
	}
}

// assetServer serves content over HTTPS as handle decides, and returns its address and a client that trusts it.
func assetServer(t *testing.T, handle http.HandlerFunc) (string, *http.Client) {
	t.Helper()
	server := httptest.NewUnstartedServer(handle)
	// A client that gives up may leave connections half-opened, which is no news here.
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	client := assetClient(assetTimeout)
	client.Transport.(*http.Transport).TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig
	return server.URL + "/asset.bin", client
}

func checksum(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func TestDownloadFetchesRangesInParallel(t *testing.T) {
	content := bytes.Repeat([]byte("0123456789abcdef"), 5<<16+1000)
	var mutex sync.Mutex
	ranges := map[string]int{}
	address, client := assetServer(t, func(w http.ResponseWriter, r *http.Request) {
		mutex.Lock()
		ranges[r.Header.Get("Range")]++
		again := r.Header.Get("Range") == "bytes=1048576-2097151" && ranges[r.Header.Get("Range")] < 3
		mutex.Unlock()
		// One range is served only at the third attempt.
		if again {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		http.ServeContent(w, r, "asset.bin", time.Time{}, bytes.NewReader(content))
	})
	destination := filepath.Join(t.TempDir(), "asset.partial")
	if err := download(context.Background(), client, address, destination, checksum(content)); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(destination); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("downloaded %d of %d bytes, %v", len(got), len(content), err)
	}
	want := map[string]int{"": 1, "bytes=0-1048575": 1, "bytes=1048576-2097151": 3, "bytes=2097152-3145727": 1, "bytes=3145728-4194303": 1,
		"bytes=4194304-5242879": 1, fmt.Sprintf("bytes=5242880-%d", len(content)-1): 1}
	if fmt.Sprint(ranges) != fmt.Sprint(want) {
		t.Fatalf("requests = %v, want %v", ranges, want)
	}

	wantError(t, download(context.Background(), client, address, destination, checksum([]byte("another asset"))), "VM asset checksum mismatch: asset.partial")
}

func TestDownloadGivesUpOnAServerThatKeepsFailing(t *testing.T) {
	attempts := 0
	address, client := assetServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.Header().Set("Accept-Ranges", "bytes")
			w.Header().Set("Content-Length", "100")
			return
		}
		attempts++
		http.Error(w, "busy", http.StatusServiceUnavailable)
	})
	err := download(context.Background(), client, address, filepath.Join(t.TempDir(), "asset.partial"), "")
	wantError(t, err, "HTTP Error 503: Service Unavailable")
	if attempts != rangeAttempts {
		t.Fatalf("asked %d times", attempts)
	}
}

func TestDownloadRejectsWrongRanges(t *testing.T) {
	content := bytes.Repeat([]byte("x"), 100)
	for want, serve := range map[string]func(w http.ResponseWriter, r *http.Request){
		// A server that says it serves ranges and then sends the whole asset.
		"asset server returned an invalid byte range": func(w http.ResponseWriter, r *http.Request) { w.Write(content) },
		"asset download ended before the full byte range": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Range", "bytes 0-99/100")
			w.WriteHeader(http.StatusPartialContent)
			w.Write(content[:60])
		},
	} {
		requests := 0
		address, client := assetServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodHead {
				w.Header().Set("Accept-Ranges", "bytes")
				w.Header().Set("Content-Length", "100")
				return
			}
			requests++
			serve(w, r)
		})
		wantError(t, download(context.Background(), client, address, filepath.Join(t.TempDir(), "asset.partial"), checksum(content)), want)
		if requests != 1 {
			t.Errorf("%s: asked %d times for a wrong answer", want, requests)
		}
	}
}

func TestDownloadWithoutRangesReadsTheDeclaredSize(t *testing.T) {
	content := bytes.Repeat([]byte("asset"), 1000)
	declared := len(content)
	address, client := assetServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "" {
			t.Errorf("asked for %s of a server without ranges", r.Header.Get("Range"))
		}
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", fmt.Sprint(declared))
			return
		}
		w.(http.Flusher).Flush()
		w.Write(content)
	})
	destination := filepath.Join(t.TempDir(), "asset.partial")
	if err := download(context.Background(), client, address, destination, checksum(content)); err != nil {
		t.Fatal(err)
	}
	if read(t, destination) != string(content) {
		t.Fatal("the asset differs from what was served")
	}
	declared = len(content) - 1
	wantError(t, download(context.Background(), client, address, destination, checksum(content)), "VM asset exceeded its declared size")
}

func TestDownloadNeedsHTTPSAndAKnownSize(t *testing.T) {
	destination := filepath.Join(t.TempDir(), "asset.partial")
	wantError(t, download(context.Background(), assetClient(assetTimeout), "http://assets.example/asset.bin", destination, ""), "VM assets require HTTPS")
	if _, err := os.Lstat(destination); err == nil {
		t.Fatal("wrote an asset from a refused address")
	}

	for _, length := range []string{"", "0", fmt.Sprint(maxAssetBytes + 1)} {
		address, client := assetServer(t, func(w http.ResponseWriter, r *http.Request) {
			if length == "" {
				w.(http.Flusher).Flush()
				return
			}
			w.Header().Set("Content-Length", length)
		})
		wantError(t, download(context.Background(), client, address, destination, ""), "VM asset must have a known size of at most 4 GiB")
	}

	address, client := assetServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://assets.example/asset.bin", http.StatusFound)
	})
	if err := download(context.Background(), client, address, destination, ""); err == nil || !strings.Contains(err.Error(), "VM assets require HTTPS") {
		t.Fatalf("redirect to HTTP: %v", err)
	}

	address, client = assetServer(t, http.NotFound)
	wantError(t, download(context.Background(), client, address, destination, ""), "HTTP Error 404: Not Found")
}

func TestDownloadEndsWithItsContext(t *testing.T) {
	started := make(chan struct{}, rangeWorkers)
	address, client := assetServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.Header().Set("Accept-Ranges", "bytes")
			w.Header().Set("Content-Length", fmt.Sprint(64<<20))
			return
		}
		started <- struct{}{}
		<-r.Context().Done()
	})
	interrupted := errors.New("interrupted")
	ctx, cancel := context.WithCancelCause(context.Background())
	go func() {
		<-started
		cancel(interrupted)
	}()
	start := time.Now()
	if err := download(ctx, client, address, filepath.Join(t.TempDir(), "asset.partial"), ""); err != interrupted {
		t.Fatalf("error = %v", err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("gave up after %s", elapsed)
	}
}

func TestDownloadGivesUpOnAServerThatGoesQuiet(t *testing.T) {
	attempts := make(chan struct{}, rangeAttempts+1)
	address, trusting := assetServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Accept-Ranges", "bytes")
		w.Header().Set("Content-Length", "100")
		if r.Method == http.MethodHead {
			return
		}
		// The server begins the asset and then sends no more.
		attempts <- struct{}{}
		w.Header().Set("Content-Range", "bytes 0-99/100")
		w.WriteHeader(http.StatusPartialContent)
		w.Write([]byte("begun"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	client := assetClient(100 * time.Millisecond)
	client.Transport.(*http.Transport).TLSClientConfig = trusting.Transport.(*http.Transport).TLSClientConfig
	start := time.Now()
	err := download(context.Background(), client, address, filepath.Join(t.TempDir(), "asset.partial"), "")
	if !errors.Is(err, os.ErrDeadlineExceeded) || len(attempts) != rangeAttempts {
		t.Fatalf("error = %v after %d attempts", err, len(attempts))
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("gave up after %s", elapsed)
	}
}

func TestPinnedAssetsAreFetchedOnce(t *testing.T) {
	home := t.TempDir()
	h := newHost([]string{"HOME=" + home})
	asset := vm.Asset{URL: "http://assets.example/kernel.bin", SHA256: checksum([]byte("kernel"))}
	artifacts := filepath.Join(home, ".local/share/perimeter/artifacts")

	// An asset that is not in the cache is fetched, and one from a refused address leaves nothing there.
	_, err := h.fetch(context.Background(), asset)
	wantError(t, err, "VM assets require HTTPS")
	if info, err := os.Stat(artifacts); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("cache = %v, %v", info, err)
	}
	if entries, _ := os.ReadDir(artifacts); len(entries) != 0 {
		t.Fatalf("left %v", entries)
	}

	write(t, filepath.Join(artifacts, asset.SHA256), "kernel")
	path, err := h.fetch(context.Background(), asset)
	if err != nil || path != filepath.Join(artifacts, asset.SHA256) {
		t.Fatalf("cached asset = %s, %v", path, err)
	}

	builds := 0
	build := func(_ context.Context, source, target string) error {
		builds++
		// What an interrupted build left is gone.
		if _, err := os.Lstat(target); err == nil {
			return errors.New("the build's target exists")
		}
		return os.WriteFile(target, []byte("built from "+read(t, source)), 0o600)
	}
	write(t, filepath.Join(artifacts, asset.SHA256+".disk.partial", "half"), "made")
	for range 2 {
		path, err := h.derived(context.Background(), asset, ".disk", build)
		if err != nil || path != filepath.Join(artifacts, asset.SHA256+".disk") || read(t, path) != "built from kernel" {
			t.Fatalf("derived = %s, %v", path, err)
		}
	}
	if builds != 1 {
		t.Fatalf("built %d times", builds)
	}

	_, err = newHost(nil).fetch(context.Background(), asset)
	wantError(t, err, "HOME must name your home directory, which holds the bunker cache")
}
