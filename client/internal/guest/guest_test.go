//go:build linux

package guest

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/bunker"
)

const wait = 10 * time.Second

func write(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

// tools returns an environment whose PATH holds the named programs, and skips the test when one is missing.
func tools(t *testing.T, names ...string) []string {
	t.Helper()
	var directories []string
	for _, name := range names {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("%s is not installed", name)
		}
		directories = append(directories, filepath.Dir(path))
	}
	return []string{"PATH=" + strings.Join(directories, string(os.PathListSeparator))}
}

func TestGuestAgreesWithTheHost(t *testing.T) {
	if linkPort != bunker.LinkPort {
		t.Fatalf("the guest serves its link on port %d, and the host forwards port %d", linkPort, bunker.LinkPort)
	}
	if got := []string{client, sshConfigFlag, sshConfig}; !slices.Equal(got, bunker.GuestCLI) {
		t.Fatalf("the guest installs %q, and the host starts %q", got, bunker.GuestCLI)
	}
}

func TestMainRefusesWhatIsNotABunkersInit(t *testing.T) {
	for _, args := range [][]string{nil, {"reboot"}, {"process"}} {
		if status := Main(args, nil, nil); status != 1 {
			t.Errorf("Main(%q) = %d", args, status)
		}
	}
	// Only a machine's first process may end every other and restart the system.
	if os.Getpid() != 1 {
		if status := Main([]string{"vm"}, nil, nil); status != 1 {
			t.Fatalf("the vm init returned %d", status)
		}
	}
}

func TestCommandsAreFoundInTheGivenPath(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	write(t, filepath.Join(first, "data"), "", 0o644)
	write(t, filepath.Join(second, "data"), "", 0o755)
	write(t, filepath.Join(second, "tool"), "", 0o755)
	s := system{env: []string{"PATH=/nonexistent", "PATH=relative::" + first + ":" + second}}
	for name, want := range map[string]string{"tool": filepath.Join(second, "tool"), "data": filepath.Join(second, "data"), first + "/../tool": ""} {
		if got, err := s.find(name); got != want || (err == nil) != (want != "") {
			t.Errorf("find(%s) = %q, %v, want %q", name, got, err, want)
		}
	}
	if got, err := s.find(filepath.Join(second, "tool")); err != nil || got != filepath.Join(second, "tool") {
		t.Fatalf("a program named by its path: %q, %v", got, err)
	}
	if command := (system{}).command("tool"); command.Err == nil {
		t.Fatal("found a program without a PATH")
	}
}

func TestCopyReplacesTheFileWithItsMode(t *testing.T) {
	directory := t.TempDir()
	source, destination := filepath.Join(directory, "source"), filepath.Join(directory, "home", ".ssh", "key")
	s := system{}
	check := func(content string, mode os.FileMode) {
		t.Helper()
		data, err := os.ReadFile(destination)
		info, statErr := os.Lstat(destination)
		if err != nil || statErr != nil {
			t.Fatalf("destination: %v, %v", err, statErr)
		}
		if string(data) != content || info.Mode() != mode {
			t.Fatalf("destination = %q, %v, want %q with %v", data, info.Mode(), content, mode)
		}
	}
	write(t, source, "first", 0o644)
	if err := s.copy(source, destination, 0o600, true); err != nil {
		t.Fatal(err)
	}
	check("first", 0o600)

	// A file that cannot be written is replaced, not written to.
	if err := os.Chmod(destination, 0o400); err != nil {
		t.Fatal(err)
	}
	write(t, source, "second", 0o600)
	if err := s.copy(source, destination, 0o755, false); err != nil {
		t.Fatal(err)
	}
	check("second", 0o755)

	// So is a link: what it points to stays as it is.
	other := filepath.Join(directory, "other")
	write(t, other, "untouched", 0o644)
	if err := os.Remove(destination); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, destination); err != nil {
		t.Fatal(err)
	}
	if err := s.copy(source, destination, 0o600, false); err != nil {
		t.Fatal(err)
	}
	check("second", 0o600)
	if data, _ := os.ReadFile(other); string(data) != "untouched" {
		t.Fatalf("the link's target holds %q", data)
	}

	if err := s.copy(filepath.Join(directory, "absent"), destination, 0o600, false); err == nil {
		t.Fatal("copied a file that does not exist")
	}
}

func TestSameContentComparesBytes(t *testing.T) {
	directory := t.TempDir()
	large := strings.Repeat("0123456789abcdef", 1<<13)
	for name, content := range map[string]string{"a": large, "same": large, "end": large[:len(large)-1] + "x", "short": large[:1<<16], "empty": ""} {
		write(t, filepath.Join(directory, name), content, 0o600)
	}
	for name, want := range map[string]bool{"a": true, "same": true, "end": false, "short": false, "empty": false, "absent": false} {
		if got := sameContent(filepath.Join(directory, "a"), filepath.Join(directory, name)); got != want {
			t.Errorf("sameContent(a, %s) = %v", name, got)
		}
	}
}

// vsockPair returns a connection as the guest holds one from vsock, and its other end.
func vsockPair(t *testing.T) (socket, *net.UnixConn) {
	t.Helper()
	descriptors, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	far := os.NewFile(uintptr(descriptors[1]), "far")
	defer far.Close()
	connection, err := net.FileConn(far)
	if err != nil {
		t.Fatal(err)
	}
	connection.SetDeadline(time.Now().Add(wait))
	t.Cleanup(func() { connection.Close() })
	return socket{os.NewFile(uintptr(descriptors[0]), "near")}, connection.(*net.UnixConn)
}

func TestRelayPassesOnEachEndOfData(t *testing.T) {
	left, host := vsockPair(t)
	right, sshd := vsockPair(t)
	done := make(chan struct{})
	go func() {
		relay(left, right)
		close(done)
	}()
	// The host finishes speaking, and still hears the answer that only comes afterward.
	host.Write([]byte("request"))
	host.CloseWrite()
	if heard, err := io.ReadAll(sshd); err != nil || string(heard) != "request" {
		t.Fatalf("sshd heard %q, %v", heard, err)
	}
	sshd.Write([]byte("answer"))
	sshd.CloseWrite()
	if heard, err := io.ReadAll(host); err != nil || string(heard) != "answer" {
		t.Fatalf("the host heard %q, %v", heard, err)
	}
	select {
	case <-done:
	case <-time.After(wait):
		t.Fatal("the relay did not end with its connections")
	}
	if _, err := left.Write([]byte("x")); err == nil {
		t.Fatal("the relay left its connection open")
	}
}

func TestRelayEndsBothDirectionsOnAFailure(t *testing.T) {
	left, host := vsockPair(t)
	right, sshd := vsockPair(t)
	done := make(chan struct{})
	go func() {
		relay(left, right)
		close(done)
	}()
	// The host is gone, so what sshd says cannot be delivered.
	host.Close()
	if _, err := io.ReadAll(sshd); err != nil {
		t.Fatal(err)
	}
	sshd.Write(bytes.Repeat([]byte("late"), 1<<16))
	select {
	case <-done:
	case <-time.After(wait):
		t.Fatal("the relay kept a connection whose other side failed")
	}
}

func TestVsockConnectionsReachTheGuestsService(t *testing.T) {
	const port = 52222
	accept, err := listenVsock(port)
	if err != nil {
		t.Skipf("no vsock sockets here: %v", err)
	}
	host, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(host)
	unix.SetsockoptTimeval(host, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: int64(wait.Seconds())})
	if err := unix.Connect(host, &unix.SockaddrVM{CID: unix.VMADDR_CID_LOCAL, Port: port}); err != nil {
		t.Skipf("no vsock loopback here: %v", err)
	}
	service, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	go func() {
		connection, err := service.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		said, _ := io.ReadAll(connection)
		connection.Write(append([]byte("heard "), said...))
	}()
	go serve(1, accept, dial("tcp", service.Addr().String()))
	unix.Write(host, []byte("hello"))
	unix.Shutdown(host, unix.SHUT_WR)
	var reply []byte
	for block := make([]byte, 64); ; {
		n, err := unix.Read(host, block)
		if n <= 0 || err != nil {
			break
		}
		reply = append(reply, block[:n]...)
	}
	if string(reply) != "heard hello" {
		t.Fatalf("reply = %q", reply)
	}
}

func TestServeTurnsAwayConnectionsBeyondItsLimit(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	echo, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			connection, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				io.Copy(connection, connection)
			}()
		}
	}()
	go serve(2, func() (stream, error) { return accepted(listener.Accept()) }, dial("tcp", echo.Addr().String()))
	// speak reports whether a new connection is relayed, which shows as its echo.
	speak := func() (net.Conn, bool) {
		connection, err := net.Dial("tcp4", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { connection.Close() })
		connection.SetDeadline(time.Now().Add(wait))
		connection.Write([]byte("ping"))
		n, _ := io.ReadFull(connection, make([]byte, 4))
		return connection, n == 4
	}
	first, relayed := speak()
	if _, also := speak(); !relayed || !also {
		t.Fatal("connections within the limit were not relayed")
	}
	if _, relayed := speak(); relayed {
		t.Fatal("a connection beyond the limit was relayed")
	}
	// A connection that ends makes room for another.
	first.Close()
	for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
		if _, relayed := speak(); relayed {
			break
		}
		if time.Since(start) > wait {
			t.Fatal("no room after a connection ended")
		}
	}
}

func TestForegroundReturnsTheCommandsStatus(t *testing.T) {
	s := system{env: tools(t, "sh", "sleep")}
	for script, want := range map[string]int{"exit 0": 0, "exit 3": 3, "kill -KILL $$": 128 + int(syscall.SIGKILL)} {
		if status, err := s.foreground([]string{"sh", "-c", script}, nil); err != nil || status != want {
			t.Errorf("%s: status %d, %v, want %d", script, status, err, want)
		}
	}
	if _, err := s.foreground([]string{"no-such-command"}, nil); err == nil {
		t.Fatal("ran a command that does not exist")
	}

	// The command leads a process group of its own.
	result := filepath.Join(t.TempDir(), "result")
	if status, err := s.foreground([]string{"sh", "-c", `read -r _ _ _ _ group _ < /proc/$$/stat; echo "$$ $group" > "$0"`, result}, nil); err != nil || status != 0 {
		t.Fatalf("status %d, %v", status, err)
	}
	data, _ := os.ReadFile(result)
	if ids := strings.Fields(string(data)); len(ids) != 2 || ids[0] != ids[1] || ids[1] == fmt.Sprint(syscall.Getpgrp()) {
		t.Fatalf("process and group = %q", data)
	}

	// SIGTERM goes on to the command, whose status still comes back; any other signal ends the init.
	ready := filepath.Join(t.TempDir(), "ready")
	waiting := []string{"sh", "-c", `trap 'exit 7' TERM; echo $$ > "$0"; sleep 600 & wait`, ready}
	for signal, want := range map[syscall.Signal]int{syscall.SIGTERM: 7, syscall.SIGINT: 128 + int(syscall.SIGINT)} {
		os.Remove(ready)
		signals := make(chan os.Signal, 1)
		go func() {
			for start := time.Now(); time.Since(start) < wait; time.Sleep(10 * time.Millisecond) {
				if data, _ := os.ReadFile(ready); len(data) != 0 {
					break
				}
			}
			signals <- signal
		}()
		status, err := s.foreground(waiting, signals)
		// What the command left running would outlive the test.
		var group int
		if data, _ := os.ReadFile(ready); len(data) != 0 {
			fmt.Sscan(string(data), &group)
			syscall.Kill(-group, syscall.SIGKILL)
		}
		if err != nil || status != want || group == 0 {
			t.Errorf("%v: status %d, %v, want %d", signal, status, err, want)
		}
	}
}

const terminalCheck = "terminal-check"

func TestForegroundGivesTheCommandTheTerminal(t *testing.T) {
	if _, err := os.Stat(terminalCheck); err == nil {
		// This is the copy of the test that script runs below, with a terminal.
		s := system{env: []string{"PATH=" + defaultPath}}
		status, err := s.foreground([]string{"sh", "-c", `read -r _ _ _ _ group _ _ foreground _ < /proc/$$/stat; echo "$$ $group $foreground" > result`}, nil)
		write(t, "status", fmt.Sprint(status, err), 0o600)
		return
	}
	script, err := exec.LookPath("script")
	if err != nil {
		t.Skip("script is not installed")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	write(t, filepath.Join(directory, terminalCheck), "", 0o600)
	command := exec.Command(script, "-qec", "'"+self+"' -test.run='^TestForegroundGivesTheCommandTheTerminal$'", "/dev/null")
	command.Dir = directory
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	status, _ := os.ReadFile(filepath.Join(directory, "status"))
	result, _ := os.ReadFile(filepath.Join(directory, "result"))
	// The command is its group's leader, and its group is the terminal's foreground group.
	if ids := strings.Fields(string(result)); string(status) != "0 <nil>" || len(ids) != 3 || ids[0] != ids[1] || ids[1] != ids[2] {
		t.Fatalf("status %q, process, group and foreground group %q", status, result)
	}
}
