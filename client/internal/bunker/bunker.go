// Package bunker starts the Linux guests that agents work in: a Firecracker or vfkit virtual machine, a container or a
// bubblewrap sandbox. The Perimeter link is their only network.
package bunker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/state"
)

// LinkPort is the guest's 127.0.0.1 port that carries its Perimeter link.
const LinkPort = 2223

const (
	firecrackerBackend = "firecracker"
	vfkitBackend       = "vfkit"
	dockerBackend      = "docker"
	bwrapBackend       = "bwrap"
	defaultBackend     = firecrackerBackend
	defaultDiskGiB     = 8

	readyTimeout = 90 * time.Second
	readyPoll    = 200 * time.Millisecond
	stopSeconds  = 10
	killWait     = 5 * time.Second
	logWait      = time.Second
	serveWait    = 2 * time.Second
	lockWait     = 5 * time.Second
	lockPoll     = 100 * time.Millisecond

	controlClients = 4
	controlTimeout = time.Second
	controlMessage = 16
	stopTimeout    = 3 * time.Second
	stopRequest    = "stop\n"
	stopReply      = "ok\n"

	linkClients = 32
	linkDial    = 10 * time.Second

	// Containers bind this fixed path, and a short one fits the limit on the length of a Unix socket's path.
	runtimeRoot       = "/tmp"
	runtimePrefix     = "perimeter-"
	runtimeNameLength = 16

	// How much of a guest's console and of a failed command's errors an error message quotes.
	logTail   = 4000
	errorTail = 2000
)

// Backends are the kinds of bunker, in the order the client lists them.
var Backends = []string{firecrackerBackend, vfkitBackend, dockerBackend, bwrapBackend}

// GuestCLI is how the client is started inside a bunker.
var GuestCLI = []string{guestProgram, "--ssh-config", guestSSHConfig}

// DefaultBackend is the backend a new launch profile uses on this system.
func DefaultBackend() string {
	if runtime.GOOS == darwin {
		return dockerBackend
	}
	return defaultBackend
}

// Settings is the part of a launch profile a bunker needs.
type Settings struct {
	// ProfileID is the launch profile's id, which names containers.
	ProfileID string
	// Root is the launch profile's directory; Root/host_key holds the Perimeter's pinned SSH host key.
	Root    string
	Backend string
	CPUs    int
	// Memory is in MiB.
	Memory int
	// Disk is in GiB; 0 means the default of 8.
	Disk int
	// Env is this process's environment as os.Environ returns it. Host commands get a reduced environment made from it.
	Env []string
}

func (s Settings) backend() string {
	if s.Backend == "" {
		return defaultBackend
	}
	return s.Backend
}

func (s Settings) disk() int {
	if s.Disk == 0 {
		return defaultDiskGiB
	}
	return s.Disk
}

// Endpoint is the Perimeter's SSH endpoint that a bunker links to.
type Endpoint struct {
	Host string
	Port int
}

// backend boots one kind of bunker and enters its guest.
type backend interface {
	boot(ctx context.Context) error
	// ready returns once commands can run in the guest.
	ready(ctx context.Context) error
	// halt asks the guest to shut down.
	halt()
	exec(argv []string, tty bool) []string
}

// kind is what the client knows of a backend before a bunker of it starts.
type kind struct {
	preflight func(ctx context.Context, h host, name string) error
	open      func(b *Bunker) backend
	remove    func(ctx context.Context, h host, settings Settings, directory string) error
	// link says that the guest reaches the Perimeter through a socket this client serves, not through its sshd.
	link bool
}

func kindOf(name string) (kind, error) {
	switch name {
	case firecrackerBackend:
		return kind{preflight: preflightFirecracker, open: openFirecracker}, nil
	case vfkitBackend:
		return kind{preflight: preflightVfkit, open: openVfkit}, nil
	case dockerBackend:
		return kind{preflight: preflightContainer, open: openContainer, remove: removeContainer}, nil
	case bwrapBackend:
		return kind{preflight: preflightBwrap, open: openBwrap, remove: removeBwrap, link: true}, nil
	}
	return kind{}, fmt.Errorf("unknown bunker backend %q", name)
}

// Preflight checks that this computer can run bunkers of backend, fetching what the check itself runs. env is this
// process's environment as os.Environ returns it.
func Preflight(backend string, env []string) error {
	kind, err := kindOf(backend)
	if err != nil {
		return err
	}
	if _, err := pinnedImage(); err != nil {
		return err
	}
	h := newHost(env)
	if err := h.require(sshProgram, h.tar()); err != nil {
		return err
	}
	return kind.preflight(context.Background(), h, backend)
}

// Remove deletes what a bunker of settings' backend keeps outside directory, and makes directory removable.
func Remove(settings Settings, directory string) error {
	settings.Backend = settings.backend()
	kind, err := kindOf(settings.Backend)
	if err != nil || kind.remove == nil {
		return err
	}
	return kind.remove(context.Background(), newHost(settings.Env), settings, filepath.Clean(directory))
}

// Bunker is one launch: the seed, the Perimeter link and the stop control. Its backend boots and enters the guest.
type Bunker struct {
	settings                   Settings
	host                       host
	directory, workspace, self string
	endpoint                   *Endpoint
	// runtime is this launch's directory of sockets and the seed, which Close removes.
	runtime string
	kind    kind
	backend backend
	// process is the hypervisor or the container engine, for the backends that keep one running.
	process       *process
	control, link net.Listener
	serving       sync.WaitGroup
	// running is the run lock, held while this launch or its guest lives.
	running       *os.File
	stopping      chan struct{}
	stop, closing sync.Once
}

// Start boots the bunker of directory and returns once commands can run in it. self is this executable's path, and a nil
// endpoint means no Perimeter link. When ctx ends first, Start stops the bunker and returns ctx's cause.
func Start(ctx context.Context, settings Settings, directory, workspace, self string, endpoint *Endpoint) (*Bunker, error) {
	b, err := open(settings, directory, workspace, self, endpoint)
	if err != nil {
		return nil, err
	}
	if err := b.start(ctx); err != nil {
		b.Close()
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		return nil, err
	}
	return b, nil
}

func open(settings Settings, directory, workspace, self string, endpoint *Endpoint) (*Bunker, error) {
	settings.Backend = settings.backend()
	kind, err := kindOf(settings.Backend)
	if err != nil {
		return nil, err
	}
	b := &Bunker{settings: settings, host: newHost(settings.Env), directory: filepath.Clean(directory), workspace: workspace,
		self: self, endpoint: endpoint, kind: kind, stopping: make(chan struct{})}
	if b.runtime, err = runtimeDirectory(runtimeRoot, os.Getuid(), b.directory); err != nil {
		return nil, err
	}
	b.backend = kind.open(b)
	return b, nil
}

func (b *Bunker) start(ctx context.Context) (err error) {
	if b.running, err = lockRun(ctx, b.directory, lockWait); err != nil {
		return err
	}
	os.RemoveAll(b.runtime)
	if err := os.Mkdir(b.runtime, privateDirectory); err != nil {
		return err
	}
	_, initialized := os.Stat(filepath.Join(b.directory, initializedFile))
	if err := b.writeSeed(ctx, filepath.Join(b.runtime, seedDirectory), initialized != nil); err != nil {
		return err
	}
	// The socket's path is fixed and owned by this launch. No saved PID is ever signaled, and no guest data determines a
	// host command or filename.
	if b.control, err = b.serve(controlSocket, controlClients, b.answerControl); err != nil {
		return err
	}
	if b.endpoint != nil && b.kind.link {
		if b.link, err = b.serve(linkSocket, linkClients, b.forward); err != nil {
			return err
		}
	}
	if err := b.backend.boot(ctx); err != nil {
		return err
	}
	saved, err := json.Marshal(runtimeState{filepath.Join(b.runtime, controlSocket)})
	if err != nil {
		return err
	}
	if err := state.Write(filepath.Join(b.directory, runtimeFile), saved); err != nil {
		return err
	}
	if err := b.backend.ready(ctx); err != nil {
		return err
	}
	return state.Write(filepath.Join(b.directory, initializedFile), []byte(initializedMark))
}

// runtimeState is what a running bunker saves for perimeter stop to find it.
type runtimeState struct {
	Control string `json:"control"`
}

// serve accepts up to limit clients at a time on a socket of the runtime directory.
func (b *Bunker) serve(name string, limit int, handle func(net.Conn)) (net.Listener, error) {
	server, err := net.Listen("unix", filepath.Join(b.runtime, name))
	if err != nil {
		return nil, err
	}
	slots := make(chan struct{}, limit)
	b.serving.Go(func() {
		for {
			client, err := server.Accept()
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				go func() {
					defer func() { <-slots }()
					defer client.Close()
					handle(client)
				}()
			default:
				client.Close()
			}
		}
	})
	return server, nil
}

func (b *Bunker) answerControl(client net.Conn) {
	client.SetDeadline(time.Now().Add(controlTimeout))
	request := make([]byte, controlMessage)
	if n, _ := client.Read(request); string(request[:n]) == stopRequest {
		b.stop.Do(func() { close(b.stopping) })
		client.Write([]byte(stopReply))
	}
}

// forward joins a guest's connection on the link socket to the Perimeter.
func (b *Bunker) forward(client net.Conn) {
	perimeter, err := net.DialTimeout("tcp", net.JoinHostPort(b.endpoint.Host, strconv.Itoa(b.endpoint.Port)), linkDial)
	if err != nil {
		return
	}
	defer perimeter.Close()
	left, leftOK := client.(stream)
	right, rightOK := perimeter.(stream)
	if leftOK && rightOK {
		relay(left, right)
	}
}

// Check reports why the bunker can no longer be used: perimeter stop asked it to stop, or its guest exited.
func (b *Bunker) Check() error {
	select {
	case <-b.stopping:
		return errors.New("bunker stopped by perimeter stop")
	default:
	}
	if b.process != nil && !b.process.alive() {
		return fmt.Errorf("the %s bunker exited; its disk was retained. Log: %s", b.settings.Backend, text(b.bootLog()))
	}
	return nil
}

// bootLog is the end of what the hypervisor or the container engine printed.
func (b *Bunker) bootLog() []byte {
	if b.process == nil {
		return nil
	}
	return b.process.tail(logTail)
}

// Exec returns the host command that runs argv in the guest's workspace, with a terminal of its own when tty is set.
func (b *Bunker) Exec(argv []string, tty bool) []string {
	return b.backend.exec(argv, tty)
}

// Close shuts the guest down, keeping its disk, and removes what the launch left on the host. It is safe to call more
// than once.
func (b *Bunker) Close() {
	b.closing.Do(func() {
		b.stop.Do(func() { close(b.stopping) })
		if b.process != nil {
			if b.process.alive() {
				b.backend.halt()
				if !b.process.wait(stopSeconds * time.Second) {
					b.process.kill()
					b.process.wait(killWait)
				}
			}
			b.process.close()
		}
		for _, server := range []net.Listener{b.link, b.control} {
			if server != nil {
				server.Close()
			}
		}
		served := make(chan struct{})
		go func() {
			b.serving.Wait()
			close(served)
		}()
		select {
		case <-served:
		case <-time.After(serveWait):
		}
		if b.control != nil {
			os.Remove(filepath.Join(b.directory, runtimeFile))
		}
		// Without the run lock, the runtime directory may still serve a guest that is shutting down.
		if b.running != nil {
			os.RemoveAll(b.runtime)
			b.running.Close()
		}
	})
}

// EnsureStopped returns the bunker's run lock once no guest of directory is running. A launch's hypervisor inherits
// the lock and holds it until it exits; closing the returned lock releases this process's hold.
func EnsureStopped(directory string) (io.Closer, error) {
	lock, err := lockRun(context.Background(), directory, lockWait)
	if err != nil {
		return nil, err
	}
	return lock, nil
}

func lockRun(ctx context.Context, directory string, wait time.Duration) (*os.File, error) {
	lock, err := os.OpenFile(filepath.Join(directory, runLockFile), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, privateFile)
	if err != nil {
		return nil, err
	}
	for deadline := time.Now().Add(wait); ; {
		err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return lock, nil
		}
		switch {
		case !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR):
		case time.Now().After(deadline):
			err = errors.New("the previous VM process is still shutting down; retry shortly")
		case !sleep(ctx, lockPoll):
			err = context.Cause(ctx)
		default:
			continue
		}
		lock.Close()
		return nil, err
	}
}

// Stop asks the client that runs the bunker of directory to shut it down.
func Stop(directory string) error {
	stopped := errors.New("this VM is not running")
	saved, err := os.ReadFile(filepath.Join(directory, runtimeFile))
	if errors.Is(err, fs.ErrNotExist) {
		return stopped
	}
	if err != nil {
		return err
	}
	var running runtimeState
	if err := json.Unmarshal(saved, &running); err != nil {
		return err
	}
	client, err := net.DialTimeout("unix", running.Control, stopTimeout)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		return stopped
	}
	if err != nil {
		return err
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(stopTimeout))
	if _, err := client.Write([]byte(stopRequest)); err != nil {
		return err
	}
	reply := make([]byte, controlMessage)
	if n, _ := client.Read(reply); string(reply[:n]) != stopReply {
		return errors.New("VM did not acknowledge the stop request")
	}
	return nil
}

// runtimeDirectory is where a launch of the bunker in directory keeps its sockets and seed: under root, in the
// directory of the user uid.
func runtimeDirectory(root string, uid int, directory string) (string, error) {
	parent := filepath.Join(root, runtimePrefix+strconv.Itoa(uid))
	if err := os.Mkdir(parent, privateDirectory); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", err
	}
	// Anyone can make a directory of this name in a shared root before this user does.
	info, err := os.Lstat(parent)
	if err != nil {
		return "", err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || int(owner.Uid) != uid || info.Mode()&othersAccess != 0 {
		return "", fmt.Errorf("%s must be an owner-only directory", parent)
	}
	sum := sha256.Sum256([]byte(directory))
	return filepath.Join(parent, hex.EncodeToString(sum[:])[:runtimeNameLength]), nil
}

// sleep waits for pause and reports whether ctx is still live.
func sleep(ctx context.Context, pause time.Duration) bool {
	timer := time.NewTimer(pause)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
