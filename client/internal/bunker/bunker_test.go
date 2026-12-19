package bunker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/state"
)

// shortDir makes a temporary directory whose path leaves room for the name of a Unix socket.
func shortDir(t *testing.T) string {
	t.Helper()
	root := os.TempDir()
	if len(root) > 40 {
		root = "/tmp"
	}
	directory, err := os.MkdirTemp(root, "bunker")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	return directory
}

// tools returns the PATH setting that holds the named programs, and skips the test when one is missing.
func tools(t *testing.T, names ...string) string {
	t.Helper()
	var directories []string
	for _, name := range names {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("%s is not installed", name)
		}
		if directory := filepath.Dir(path); !slices.Contains(directories, directory) {
			directories = append(directories, directory)
		}
	}
	return "PATH=" + strings.Join(directories, string(os.PathListSeparator))
}

// script installs a shell script as a program of directory.
func script(t *testing.T, directory, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(directory, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func wantError(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || err.Error() != want {
		t.Fatalf("error = %v, want %s", err, want)
	}
}

// fakeBackend stands for a guest that needs no hypervisor.
type fakeBackend struct {
	command []string
	stop    func()
}

func (f fakeBackend) boot(context.Context) error   { return nil }
func (f fakeBackend) ready(context.Context) error  { return nil }
func (f fakeBackend) exec([]string, bool) []string { return f.command }
func (f fakeBackend) halt() {
	if f.stop != nil {
		f.stop()
	}
}

// described is a bunker as open makes it, without touching the host.
func described(backend string, env ...string) *Bunker {
	b := &Bunker{settings: Settings{ProfileID: "0123456789abcdef", Backend: backend}, host: newHost(env),
		directory: "/state/instances/vm-42", runtime: "/tmp/perimeter-1000/0123456789abcdef", self: "/usr/local/bin/perimeter",
		stopping: make(chan struct{})}
	kind, _ := kindOf(backend)
	b.backend = kind.open(b)
	return b
}

func TestEveryBackendIsKnown(t *testing.T) {
	for _, name := range Backends {
		if _, err := kindOf(name); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Contains(Backends, DefaultBackend()) {
		t.Fatalf("default backend %s is not listed", DefaultBackend())
	}
	wantError(t, Preflight("qemu", nil), `unknown bunker backend "qemu"`)
	if _, err := Start(context.Background(), Settings{Backend: "qemu"}, t.TempDir(), t.TempDir(), "/perimeter", nil); err == nil {
		t.Fatal("started a bunker of an unknown backend")
	}
}

func TestPreflightNamesWhatIsMissing(t *testing.T) {
	if _, err := pinnedImage(); err != nil {
		wantError(t, Preflight("docker", nil), "no bunker image is pinned for "+arch()+"; build one with dev/vm-artifacts")
		return
	}
	bin := t.TempDir()
	env := []string{"PATH=" + bin}
	for _, program := range []string{"ssh", "tar", "docker"} {
		wantError(t, Preflight("docker", env), program+" is required for this bunker backend")
		script(t, bin, program, "")
	}
	if err := Preflight("docker", env); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "linux" {
		return
	}
	wantError(t, Preflight("vfkit", env), "vfkit bunkers require an Apple silicon Mac")
	wantError(t, Preflight("bwrap", env), "bwrap is required for this bunker backend")
	script(t, bin, "bwrap", "")
	wantError(t, Preflight("bwrap", env), "script is required for this bunker backend")
	if arch() != "x86_64" {
		wantError(t, Preflight("firecracker", env), "Firecracker bunkers require x86_64 Linux")
	} else {
		wantError(t, Preflight("firecracker", env), "mke2fs is required for this bunker backend")
	}
}

func TestContainerNameComesFromProfileAndIdentity(t *testing.T) {
	if got := containerName(Settings{ProfileID: "0123456789abcdef"}, "/state/instances/vm-42"); got != "perimeter-01234567-vm-42" {
		t.Fatalf("name = %s", got)
	}
	if got := containerName(Settings{ProfileID: "abc"}, "instances/review/"); got != "perimeter-abc-review" {
		t.Fatalf("name = %s", got)
	}
}

func TestRuntimeDirectoryIsOwnerOnly(t *testing.T) {
	root, uid := t.TempDir(), os.Getuid()
	parent := filepath.Join(root, "perimeter-"+strconv.Itoa(uid))
	for range 2 {
		got, err := runtimeDirectory(root, uid, "/profiles/default/instances/vm-42")
		// The name is the start of the SHA-256 of the bunker's directory.
		if err != nil || got != filepath.Join(parent, "bd3682a19747531a") {
			t.Fatalf("runtime directory = %s, %v", got, err)
		}
	}
	if info, err := os.Lstat(parent); err != nil || info.Mode() != os.ModeDir|0o700 {
		t.Fatalf("parent = %v, %v", info, err)
	}
	if _, err := os.Lstat(filepath.Join(parent, "bd3682a19747531a")); err == nil {
		t.Fatal("the launch's own directory was made before the launch")
	}

	if err := os.Chmod(parent, 0o750); err != nil {
		t.Fatal(err)
	}
	_, err := runtimeDirectory(root, uid, "/x")
	wantError(t, err, parent+" must be an owner-only directory")

	// A directory that this user did not make.
	foreign := filepath.Join(root, "perimeter-"+strconv.Itoa(uid+1))
	_, err = runtimeDirectory(root, uid+1, "/x")
	wantError(t, err, foreign+" must be an owner-only directory")

	private := t.TempDir()
	if err := os.Remove(parent); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(private, parent); err != nil {
		t.Fatal(err)
	}
	_, err = runtimeDirectory(root, uid, "/x")
	wantError(t, err, parent+" must be an owner-only directory")
}

func TestGuestCommandsUseOnlyTheBunkersKeys(t *testing.T) {
	ssh := func(transport string) []string {
		return []string{"ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
			"-o", "ForwardAgent=no", "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null",
			"-o", `UserKnownHostsFile="/state/instances/vm-42/known_hosts"`, "-o", "HostKeyAlias=monitor-vm", "-o", "ConnectTimeout=5",
			"-o", "LogLevel=ERROR", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3", "-o", "ProxyCommand=" + transport,
			"-S", "/tmp/perimeter-1000/0123456789abcdef/ssh.ctl", "-i", "/state/instances/vm-42/admin"}
	}
	for backend, transport := range map[string]string{
		"firecracker": "/usr/local/bin/perimeter _vm-connect /tmp/perimeter-1000/0123456789abcdef/vsock",
		"vfkit":       "nc -U /tmp/perimeter-1000/0123456789abcdef/vsock",
		"docker":      "docker exec -i -u root perimeter-01234567-vm-42 /usr/sbin/sshd -i -f /etc/ssh/sshd_config.monitor",
	} {
		b := described(backend)
		argv := append(slices.Clone(GuestCLI), "run", "--", "echo", "it's here")
		remote := `cd /workspace && exec /opt/monitor/perimeter --ssh-config /home/agent/.config/perimeter/ssh_config run -- echo 'it'"'"'s here'`
		if got, want := b.Exec(argv, true), append(ssh(transport), "-o", "ClearAllForwardings=yes", "-t", "agent@monitor-vm", remote); !slices.Equal(got, want) {
			t.Errorf("%s with a terminal:\n got %q\nwant %q", backend, got, want)
		}
		if got, want := b.Exec(argv, false), append(ssh(transport), "-o", "ClearAllForwardings=yes", "agent@monitor-vm", remote); !slices.Equal(got, want) {
			t.Errorf("%s without a terminal:\n got %q\nwant %q", backend, got, want)
		}
	}
}

func TestMasterConnectionCarriesTheLink(t *testing.T) {
	b := described("firecracker")
	connection := b.backend.(*firecracker)
	plain := connection.ssh()
	if got, want := connection.master(), append(slices.Clone(plain), "-M", "-fN", "agent@monitor-vm"); !slices.Equal(got, want) {
		t.Fatalf("without a link:\n got %q\nwant %q", got, want)
	}
	for host, forward := range map[string]string{"203.0.113.7": "127.0.0.1:2223:203.0.113.7:2022", "2001:db8::7": "127.0.0.1:2223:[2001:db8::7]:2022"} {
		b.endpoint = &Endpoint{host, 2022}
		want := append(slices.Clone(plain), "-M", "-fN", "-o", "ExitOnForwardFailure=yes", "-R", forward, "agent@monitor-vm")
		if got := connection.master(); !slices.Equal(got, want) {
			t.Fatalf("link to %s:\n got %q\nwant %q", host, got, want)
		}
	}
}

func TestSSHOptionsQuoteTheirPaths(t *testing.T) {
	b := described("firecracker")
	b.directory, b.self = `/state/my "own" \instances/vm-42`, "/opt/my tools/100%/perimeter"
	b.backend = openFirecracker(b)
	options := b.Exec([]string{"true"}, false)
	for _, want := range []string{
		// A known hosts file is quoted for ssh's own parser, and a proxy command for ssh's percent expansion and the shell.
		`UserKnownHostsFile="/state/my \"own\" \\instances/vm-42/known_hosts"`,
		`ProxyCommand='/opt/my tools/100%%/perimeter' _vm-connect /tmp/perimeter-1000/0123456789abcdef/vsock`,
	} {
		if !slices.Contains(options, want) {
			t.Errorf("missing %s in %q", want, options)
		}
	}
}

func TestShellJoinQuotesForAPOSIXShell(t *testing.T) {
	got := shellJoin([]string{"a b", "it's", "", "ok-1.2/x_y@z%+=:,", "$HOME", "é", "tab\there", "new\nline"})
	want := `'a b' 'it'"'"'s' '' ok-1.2/x_y@z%+=:, '$HOME' 'é' 'tab` + "\t" + `here' 'new` + "\n" + `line'`
	if got != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
}

func TestBwrapCommandIsolatesTheAgent(t *testing.T) {
	bin := t.TempDir()
	script(t, bin, "bwrap", "")
	b := described("bwrap", "PATH=/nonexistent:relative:"+bin, "TERM=xterm-256color")
	b.backend = &bwrap{bunker: b, tree: "/cache/artifacts/image.tree"}
	sandbox := func(session ...string) []string {
		command := []string{filepath.Join(bin, "bwrap"), "--unshare-all", "--unshare-user", "--die-with-parent", "--cap-drop", "ALL",
			"--uid", "1000", "--gid", "1000", "--hostname", "vm-42",
			"--overlay-src", "/cache/artifacts/image.tree", "--overlay", "/state/instances/vm-42/upper", "/state/instances/vm-42/work", "/",
			"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/run",
			"--ro-bind", "/tmp/perimeter-1000/0123456789abcdef", "/run/host", "--ro-bind", "/usr/local/bin/perimeter", "/run/perimeter",
			"--clearenv", "--setenv", "HOME", "/home/agent", "--setenv", "USER", "agent",
			"--setenv", "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "--setenv", "TERM", "xterm-256color",
			"--chdir", "/workspace"}
		return append(append(command, session...), "--", "/run/perimeter", "_guest", "process", "echo", "two words")
	}
	argv := []string{"echo", "two words"}
	if got, want := b.Exec(argv, false), sandbox("--new-session"); !slices.Equal(got, want) {
		t.Fatalf("without a terminal:\n got %q\nwant %q", got, want)
	}
	// With a terminal, script gives the sandbox one of its own.
	if got, want := b.Exec(argv, true), []string{"script", "-qec", shellJoin(sandbox()), "/dev/null"}; !slices.Equal(got, want) {
		t.Fatalf("with a terminal:\n got %q\nwant %q", got, want)
	}
	if !strings.HasSuffix(b.Exec(argv, true)[2], " -- /run/perimeter _guest process echo 'two words'") {
		t.Fatalf("script command = %s", b.Exec(argv, true)[2])
	}

	b.host = newHost([]string{"PATH=" + bin})
	if got := b.Exec(argv, false); got[slices.Index(got, "TERM")+1] != "dumb" {
		t.Fatalf("TERM without a terminal type = %q", got)
	}
}

func TestSandboxShowsFirecrackerOnlyItsMounts(t *testing.T) {
	bin := t.TempDir()
	script(t, bin, "bwrap", "")
	got, err := newHost([]string{"PATH=" + bin}).sandbox("/cache/firecracker.bin", "--ro-bind", "/cache/kernel", "/kernel")
	want := []string{filepath.Join(bin, "bwrap"), "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
		"--clearenv", "--setenv", "PATH", "/usr/bin:/bin", "--proc", "/proc", "--dev", "/dev", "--dev-bind", "/dev/kvm", "/dev/kvm",
		"--ro-bind", "/cache/firecracker.bin", "/firecracker", "--ro-bind", "/cache/kernel", "/kernel", "--", "/firecracker"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("sandbox = %q, %v\n    want %q", got, err, want)
	}
	_, err = newHost([]string{"PATH=" + t.TempDir()}).sandbox("/cache/firecracker.bin")
	wantError(t, err, "install bubblewrap (bwrap) to isolate the Firecracker process")
}

func TestFirecrackerGuestHasDisksAndVsockOnly(t *testing.T) {
	b := described("firecracker")
	b.settings.CPUs, b.settings.Memory = 2, 4096
	guest := b.backend.(*firecracker)
	config, err := json.Marshal(guest.configuration())
	if err != nil {
		t.Fatal(err)
	}
	var got, want any
	json.Unmarshal(config, &got)
	json.Unmarshal([]byte(`{
		"boot-source": {"kernel_image_path": "/kernel", "boot_args": "console=ttyS0 reboot=k panic=1 pci=off i8042.noaux i8042.nomux i8042.dumbkbd root=/dev/vda ro init=/sbin/monitor-init"},
		"drives": [
			{"drive_id": "image", "path_on_host": "/image.ext4", "is_root_device": true, "is_read_only": true},
			{"drive_id": "state", "path_on_host": "/state.ext4", "is_root_device": false, "is_read_only": false, "cache_type": "Writeback"},
			{"drive_id": "seed", "path_on_host": "/seed.ext4", "is_root_device": false, "is_read_only": true}],
		"machine-config": {"vcpu_count": 2, "mem_size_mib": 4096},
		"network-interfaces": [],
		"vsock": {"guest_cid": 3, "uds_path": "/run/monitor/vsock"}}`), &want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("configuration = %s", config)
	}
	mounts := []string{"--ro-bind", "/cache/kernel", "/kernel", "--ro-bind", "/cache/image.ext4", "/image.ext4",
		"--bind", "/state/instances/vm-42/state.ext4", "/state.ext4", "--ro-bind", "/tmp/perimeter-1000/0123456789abcdef/seed.ext4", "/seed.ext4",
		"--bind", "/tmp/perimeter-1000/0123456789abcdef", "/run/monitor"}
	if got := guest.mounts("/cache/kernel", "/cache/image.ext4"); !slices.Equal(got, mounts) {
		t.Fatalf("mounts = %q\n   want %q", got, mounts)
	}
}

func TestVfkitGuestHasDisksAndVsockOnly(t *testing.T) {
	b := described("vfkit")
	b.settings.CPUs, b.settings.Memory = 2, 4096
	want := []string{"--cpus", "2", "--memory", "4096",
		"--bootloader", `linux,kernel=/cache/kernel,initrd=/tmp/perimeter-1000/0123456789abcdef/initrd,cmdline="console=hvc0 root=/dev/vda ro init=/sbin/monitor-init panic=1"`,
		"--device", "virtio-blk,path=/cache/image.ext4,readonly", "--device", "virtio-blk,path=/state/instances/vm-42/state.ext4",
		"--device", "virtio-blk,path=/tmp/perimeter-1000/0123456789abcdef/seed.ext4,readonly",
		"--device", "virtio-vsock,port=22,socketURL=/tmp/perimeter-1000/0123456789abcdef/vsock,connect",
		"--device", "virtio-serial,logFilePath=/state/instances/vm-42/console.log"}
	if got := b.backend.(*vfkit).arguments("/cache/kernel", "/cache/image.ext4"); !slices.Equal(got, want) {
		t.Fatalf("arguments = %q\n     want %q", got, want)
	}
	if emptyInitrd != "07070100000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000B00000000TRAILER!!!\x00\x00\x00\x00" {
		t.Fatalf("initrd = %q", emptyInitrd)
	}
}

func TestHostCommandsSeeAReducedEnvironment(t *testing.T) {
	bin := t.TempDir()
	script(t, bin, "show", `echo "$PATH|$HOME|$LC_ALL|${OWNER_KEY-unset}|${SSH_AUTH_SOCK-unset}"; echo "to stderr  " >&2; exit "$1"`)
	h := newHost([]string{"OWNER_KEY=secret", "PATH=" + bin, "SSH_AUTH_SOCK=/agent", "HOME=/home/me", "LC_ALL=C.UTF-8", "LD_PRELOAD=/x.so"})
	if want := []string{"PATH=" + bin, "HOME=/home/me", "LC_ALL=C.UTF-8"}; !slices.Equal(h.env, want) {
		t.Fatalf("environment = %q, want %q", h.env, want)
	}
	output, err := h.run(context.Background(), time.Minute, nil, "show", "0")
	if err != nil || string(output) != bin+"|/home/me|C.UTF-8|unset|unset\n" {
		t.Fatalf("output = %q, %v", output, err)
	}
	_, err = h.run(context.Background(), time.Minute, nil, "show", "3")
	wantError(t, err, "show exited with status 3: to stderr")
	if err := h.require("show", "absent"); err == nil || err.Error() != "absent is required for this bunker backend" {
		t.Fatalf("require = %v", err)
	}
	if _, err := h.run(context.Background(), time.Minute, nil, "absent"); !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("missing program: %v", err)
	}
}

func TestHostCommandsEndWithTheirTimeoutOrContext(t *testing.T) {
	h := newHost([]string{tools(t, "sleep")})
	start := time.Now()
	_, err := h.run(context.Background(), 100*time.Millisecond, nil, "sleep", "60")
	wantError(t, err, "sleep timed out after 0 seconds")
	interrupted := errors.New("interrupted")
	ctx, cancel := context.WithCancelCause(context.Background())
	time.AfterFunc(100*time.Millisecond, func() { cancel(interrupted) })
	if _, err := h.run(ctx, time.Minute, nil, "sleep", "60"); err != interrupted {
		t.Fatalf("error = %v", err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("commands took %s to end", elapsed)
	}
}

func TestRunLockWaitsForThePreviousGuest(t *testing.T) {
	directory := t.TempDir()
	held, err := EnsureStopped(directory)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(directory, "running.lock")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("lock = %v, %v", info, err)
	}
	_, err = lockRun(context.Background(), directory, 150*time.Millisecond)
	wantError(t, err, "the previous VM process is still shutting down; retry shortly")
	interrupted := errors.New("interrupted")
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(interrupted)
	if _, err := lockRun(ctx, directory, time.Minute); err != interrupted {
		t.Fatalf("error = %v", err)
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := EnsureStopped(directory)
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
}

func TestGuestProcessKeepsTheRunLock(t *testing.T) {
	h := newHost([]string{tools(t, "sleep")})
	directory := t.TempDir()
	lock, err := lockRun(context.Background(), directory, lockWait)
	if err != nil {
		t.Fatal(err)
	}
	guest, err := h.spawn([]string{"sleep", "1"}, false, lock)
	if err != nil {
		t.Fatal(err)
	}
	lock.Close()
	if _, err := lockRun(context.Background(), directory, 100*time.Millisecond); err == nil {
		t.Fatal("took the run lock while the guest's process lives")
	}
	if !guest.wait(10 * time.Second) {
		t.Fatal("the process did not end")
	}
	guest.close()
	free, err := lockRun(context.Background(), directory, lockWait)
	if err != nil {
		t.Fatal(err)
	}
	free.Close()
}

func TestStopReachesTheRunningBunker(t *testing.T) {
	directory := t.TempDir()
	wantError(t, Stop(directory), "this VM is not running")

	b := &Bunker{directory: directory, runtime: filepath.Join(shortDir(t), "launch"), backend: fakeBackend{}, stopping: make(chan struct{})}
	var err error
	if b.running, err = lockRun(context.Background(), directory, lockWait); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(b.runtime, 0o700); err != nil {
		t.Fatal(err)
	}
	if b.control, err = b.serve(controlSocket, controlClients, b.answerControl); err != nil {
		t.Fatal(err)
	}
	// The state file may hold its JSON with any spacing.
	write(t, filepath.Join(directory, "runtime.json"), `{"control": "`+filepath.Join(b.runtime, controlSocket)+`"}`)

	// Only the stop request stops the bunker.
	other, err := net.Dial("unix", filepath.Join(b.runtime, controlSocket))
	if err != nil {
		t.Fatal(err)
	}
	other.Write([]byte("status\n"))
	if reply, _ := io.ReadAll(other); len(reply) != 0 {
		t.Fatalf("reply to another request = %q", reply)
	}
	other.Close()
	if err := b.Check(); err != nil {
		t.Fatal(err)
	}
	if err := Stop(directory); err != nil {
		t.Fatal(err)
	}
	wantError(t, b.Check(), "bunker stopped by perimeter stop")

	b.Close()
	b.Close()
	for _, path := range []string{b.runtime, filepath.Join(directory, "runtime.json")} {
		if _, err := os.Lstat(path); err == nil {
			t.Errorf("%s is left after the bunker closed", path)
		}
	}
	wantError(t, Stop(directory), "this VM is not running")
	free, err := lockRun(context.Background(), directory, 0)
	if err != nil {
		t.Fatal("the run lock is still held: ", err)
	}
	free.Close()
}

func TestStopNeedsTheBunkersAnswer(t *testing.T) {
	directory, sockets := t.TempDir(), shortDir(t)
	control := filepath.Join(sockets, controlSocket)
	write(t, filepath.Join(directory, "runtime.json"), `{"control":"`+control+`"}`)
	wantError(t, Stop(directory), "this VM is not running")

	// A socket that a client left behind when it was killed.
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: control, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	stale.Close()
	wantError(t, Stop(directory), "this VM is not running")

	os.Remove(control)
	server, err := net.Listen("unix", control)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		client, err := server.Accept()
		if err != nil {
			return
		}
		defer client.Close()
		request := make([]byte, controlMessage)
		n, _ := client.Read(request)
		client.Write([]byte("no: " + string(request[:n])))
	}()
	wantError(t, Stop(directory), "VM did not acknowledge the stop request")
}

func TestControlTurnsAwayClientsBeyondItsLimit(t *testing.T) {
	b := &Bunker{runtime: shortDir(t), stopping: make(chan struct{})}
	release := make(chan struct{})
	entered := make(chan struct{}, 3)
	server, err := b.serve("limited", 2, func(net.Conn) {
		entered <- struct{}{}
		<-release
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	defer close(release)
	var clients []net.Conn
	for range 3 {
		client, err := net.Dial("unix", filepath.Join(b.runtime, "limited"))
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		clients = append(clients, client)
		if len(clients) < 3 {
			<-entered
		}
	}
	clients[2].SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := clients[2].Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("third client: %v, want it closed", err)
	}
	select {
	case <-entered:
		t.Fatal("a third client was served")
	default:
	}
}

func TestCheckReportsAGuestThatExited(t *testing.T) {
	h := newHost([]string{tools(t, "sh", "head", "tr")})
	guest, err := h.spawn([]string{"sh", "-c", `head -c 100000 /dev/zero | tr '\0' x; echo; echo "kernel panic" >&2; exit 3`}, true)
	if err != nil {
		t.Fatal(err)
	}
	b := &Bunker{settings: Settings{Backend: "vfkit"}, process: guest, backend: fakeBackend{}, stopping: make(chan struct{})}
	if !guest.wait(10 * time.Second) {
		t.Fatal("the process did not end")
	}
	<-guest.drained
	if kept := guest.tail(1 << 20); len(kept) != logBytes {
		t.Fatalf("kept %d bytes of the log", len(kept))
	}
	err = b.Check()
	want := "the vfkit bunker exited; its disk was retained. Log: " + strings.Repeat("x", logTail-len("\nkernel panic\n")) + "\nkernel panic\n"
	wantError(t, err, want)
	b.Close()
}

func TestCloseHaltsTheGuest(t *testing.T) {
	h := newHost([]string{tools(t, "sleep")})
	guest, err := h.spawn([]string{"sleep", "600"}, true)
	if err != nil {
		t.Fatal(err)
	}
	halted := false
	b := &Bunker{process: guest, stopping: make(chan struct{})}
	b.backend = fakeBackend{stop: func() {
		halted = true
		guest.kill()
	}}
	if err := b.Check(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	b.Close()
	if !halted || guest.alive() || time.Since(start) > 5*time.Second {
		t.Fatalf("halted = %v, alive = %v after %s", halted, guest.alive(), time.Since(start))
	}
}

func TestReadyTriesUntilTheGuestAnswers(t *testing.T) {
	bin, launch := t.TempDir(), t.TempDir()
	path := strings.Replace(tools(t, "cat", "sleep"), "=", "="+bin+string(os.PathListSeparator), 1)
	b := &Bunker{settings: Settings{Backend: "firecracker"}, host: newHost([]string{path}), directory: "/state/instances/vm-42",
		runtime: launch, backend: fakeBackend{}, stopping: make(chan struct{})}
	connection := &guest{b, []string{"true"}}

	// The guest's sshd answers the third attempt.
	script(t, bin, "ssh", `n=$(($(cat `+launch+`/attempts 2>/dev/null || echo 0) + 1))
echo $n > `+launch+`/attempts
echo "$*" > `+launch+`/arguments
[ $n -ge 3 ] || { echo "attempt $n refused" >&2; exit 255; }
`)
	if err := connection.ready(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := read(t, filepath.Join(launch, "arguments")); got != strings.Join(connection.master()[1:], " ")+"\n" {
		t.Fatalf("ssh ran with %s", got)
	}
	if got := read(t, filepath.Join(launch, "ssh.log")); got != "attempt 1 refused\nattempt 2 refused\n" {
		t.Fatalf("log = %q", got)
	}

	// A guest that never answers: the launch ends with its context, and with perimeter stop.
	script(t, bin, "ssh", "exec sleep 600\n")
	interrupted := errors.New("interrupted")
	ctx, cancel := context.WithCancelCause(context.Background())
	time.AfterFunc(200*time.Millisecond, func() { cancel(interrupted) })
	start := time.Now()
	if err := connection.ready(ctx); err != interrupted {
		t.Fatalf("error = %v", err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("gave up after %s", elapsed)
	}
	close(b.stopping)
	wantError(t, connection.ready(context.Background()), "bunker stopped by perimeter stop")
}

func TestLinkSocketReachesThePerimeter(t *testing.T) {
	perimeter, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer perimeter.Close()
	go func() {
		// The Perimeter answers only once the guest has finished speaking.
		connection, err := perimeter.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		request, _ := io.ReadAll(connection)
		connection.Write([]byte("heard " + string(request)))
	}()
	port := perimeter.Addr().(*net.TCPAddr).Port
	b := &Bunker{runtime: shortDir(t), endpoint: &Endpoint{"127.0.0.1", port}, stopping: make(chan struct{})}
	server, err := b.serve(linkSocket, linkClients, b.forward)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	guest, err := net.Dial("unix", filepath.Join(b.runtime, linkSocket))
	if err != nil {
		t.Fatal(err)
	}
	defer guest.Close()
	guest.SetDeadline(time.Now().Add(10 * time.Second))
	guest.Write([]byte("hello"))
	guest.(*net.UnixConn).CloseWrite()
	if reply, err := io.ReadAll(guest); err != nil || string(reply) != "heard hello" {
		t.Fatalf("reply = %q, %v", reply, err)
	}
}

func TestExportSavesTheWorkspaceOnce(t *testing.T) {
	bin, home := t.TempDir(), t.TempDir()
	script(t, bin, "guest-tar", `[ "$1" = fail ] && { printf partial; exit 1; }
[ "$1" = hang ] && exec sleep 600
printf 'archive of the workspace'
`)
	path := strings.Replace(tools(t, "sleep"), "=", "="+bin+string(os.PathListSeparator), 1)
	b := &Bunker{host: newHost([]string{path, "HOME=" + home}), stopping: make(chan struct{})}
	b.backend = fakeBackend{command: []string{"guest-tar"}}
	if err := b.Export(context.Background(), "~/saved/../workspace.tar"); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(home, "workspace.tar")
	if info, err := os.Stat(destination); err != nil || info.Mode().Perm() != 0o600 || read(t, destination) != "archive of the workspace" {
		t.Fatalf("archive = %v, %v", info, err)
	}
	wantError(t, b.Export(context.Background(), destination), "export destination already exists; choose a new file")

	other := filepath.Join(home, "other.tar")
	b.backend = fakeBackend{command: []string{"guest-tar", "fail"}}
	wantError(t, b.Export(context.Background(), other), "guest could not export its workspace")

	b.backend = fakeBackend{command: []string{"guest-tar", "hang"}}
	interrupted := errors.New("interrupted")
	ctx, cancel := context.WithCancelCause(context.Background())
	time.AfterFunc(200*time.Millisecond, func() { cancel(interrupted) })
	start := time.Now()
	if err := b.Export(ctx, other); err != interrupted {
		t.Fatalf("error = %v", err)
	}
	close(b.stopping)
	wantError(t, b.Export(context.Background(), other), "bunker stopped by perimeter stop")
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("gave up after %s", elapsed)
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 1 {
		t.Fatalf("left %v, %v", entries, err)
	}

	wantError(t, save(io.Discard, strings.NewReader("123456"), 5), "workspace export exceeds twice the bunker disk size")
	var saved strings.Builder
	if err := save(&saved, strings.NewReader("12345"), 5); err != nil || saved.String() != "12345" {
		t.Fatalf("an archive at the limit: %q, %v", saved.String(), err)
	}
}

func TestPrepareDiskKeepsAnExistingDisk(t *testing.T) {
	directory := t.TempDir()
	h := newHost([]string{"PATH=" + t.TempDir()})
	write(t, filepath.Join(directory, "state.ext4"), "disk")
	if err := h.prepareDisk(context.Background(), directory, 1); err != nil || read(t, filepath.Join(directory, "state.ext4")) != "disk" {
		t.Fatalf("existing disk: %v", err)
	}
	if err := os.Chmod(filepath.Join(directory, "state.ext4"), 0o640); err != nil {
		t.Fatal(err)
	}
	wantError(t, h.prepareDisk(context.Background(), directory, 1), "VM disk must be an owner-only regular file")

	// Without mke2fs no disk appears, and nothing half-made stays.
	empty := t.TempDir()
	if err := h.prepareDisk(context.Background(), empty, 1); !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("error = %v", err)
	}
	if entries, _ := os.ReadDir(empty); len(entries) != 0 {
		t.Fatalf("left %v", entries)
	}
}

func TestAnImageThatMke2fsCannotReadSaysWhatItTakes(t *testing.T) {
	bin, directory := t.TempDir(), t.TempDir()
	script(t, bin, "mke2fs", "echo 'mke2fs: Not a directory while populating file system' >&2\nexit 1\n")
	h := newHost([]string{"PATH=" + bin})
	image, disk := filepath.Join(directory, "image.tar.gz"), filepath.Join(directory, "disk")
	if err := os.WriteFile(image, tarball(t, [2]string{"./etc/hostname", "bunker\n"}), 0o600); err != nil {
		t.Fatal(err)
	}
	const failure = "mke2fs exited with status 1: mke2fs: Not a directory while populating file system"
	wantError(t, h.ext4(context.Background(), image, disk), failure+"\nMaking a disk from the image takes mke2fs of e2fsprogs 1.47.1 or later, and libarchive")
	wantError(t, h.ext4(context.Background(), t.TempDir(), disk), failure)
}

func TestGuestDisksAreBuiltWithMke2fs(t *testing.T) {
	h := newHost([]string{tools(t, "mke2fs")})
	directory, tree := t.TempDir(), t.TempDir()
	if err := h.prepareDisk(context.Background(), directory, 1); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(directory, "state.ext4")); err != nil || info.Size() != 1<<30 || info.Mode().Perm() != 0o600 {
		t.Fatalf("state disk = %v, %v", info, err)
	}
	write(t, filepath.Join(tree, "seed", "id"), "key")
	disk := filepath.Join(directory, "seed.ext4")
	if err := h.ext4(context.Background(), filepath.Join(tree, "seed"), disk); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(disk); err != nil || info.Size() != 4096*5/4+64<<20 || info.Mode().Perm() != 0o600 {
		t.Fatalf("seed disk = %v, %v", info, err)
	}
}

func TestStartedBunkerServesItsLinkAndStops(t *testing.T) {
	image, err := pinnedImage()
	if err != nil {
		t.Skip(err)
	}
	path := gnuTar(t, "git")
	home, root, workspace := t.TempDir(), t.TempDir(), t.TempDir()
	// The image's tree is in the cache already, so nothing is fetched or unpacked.
	if err := os.MkdirAll(filepath.Join(home, ".local/share/perimeter/artifacts", image.SHA256+".tree"), 0o700); err != nil {
		t.Fatal(err)
	}
	directory, self := filepath.Join(root, "instances", "vm-42"), filepath.Join(root, "perimeter")
	write(t, filepath.Join(root, "host_key"), "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPerimeter\n")
	write(t, self, "the client")
	write(t, filepath.Join(workspace, "main.go"), "package main\n")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := state.Keypair(filepath.Join(directory, "id")); err != nil {
		t.Fatal(err)
	}
	settings := Settings{ProfileID: "0123456789abcdef", Root: root, Backend: "bwrap", Env: []string{path, "HOME=" + home}}

	interrupted := errors.New("interrupted")
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(interrupted)
	if _, err := Start(ctx, settings, directory, workspace, self, nil); err != interrupted {
		t.Fatalf("start with an ended context: %v", err)
	}
	launch, err := runtimeDirectory(runtimeRoot, os.Getuid(), directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{launch, filepath.Join(directory, "runtime.json"), filepath.Join(directory, "initialized")} {
		if _, err := os.Lstat(name); err == nil {
			t.Fatalf("%s is left by a start that failed", name)
		}
	}

	for _, fresh := range []bool{true, false} {
		b, err := Start(context.Background(), settings, directory, workspace, self, &Endpoint{"127.0.0.1", 9})
		if err != nil {
			t.Fatal(err)
		}
		if info, err := os.Stat(launch); err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("runtime directory = %v, %v", info, err)
		}
		if names := archived(t, filepath.Join(launch, "seed", "workspace.tar")); slices.Contains(names, "main.go") != fresh {
			t.Fatalf("fresh = %v, project archive holds %q", fresh, names)
		}
		for _, name := range []string{filepath.Join(launch, linkSocket), filepath.Join(directory, "upper"), filepath.Join(directory, "work")} {
			if _, err := os.Stat(name); err != nil {
				t.Fatal(err)
			}
		}
		if command := b.Exec([]string{"true"}, false); !slices.Contains(command, filepath.Join(directory, "upper")) || command[len(command)-1] != "true" {
			t.Fatalf("command = %q", command)
		}
		if err := Stop(directory); err != nil {
			t.Fatal(err)
		}
		wantError(t, b.Check(), "bunker stopped by perimeter stop")
		b.Close()
		if read(t, filepath.Join(directory, "initialized")) != "1\n" {
			t.Fatal("the bunker is not marked as initialized")
		}
		if _, err := os.Lstat(launch); err == nil {
			t.Fatal("the runtime directory is left after the bunker closed")
		}
	}

	// Without a Perimeter to link to, no link socket is served.
	b, err := Start(context.Background(), settings, directory, workspace, self, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err := os.Lstat(filepath.Join(launch, linkSocket)); err == nil {
		t.Fatal("a link socket without a Perimeter")
	}
}
