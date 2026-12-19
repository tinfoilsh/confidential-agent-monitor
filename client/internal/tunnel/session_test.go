package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/client/agent"
)

// echo answers each connection with what it receives.
func echo(string) func(net.Conn) {
	return func(conn net.Conn) { io.Copy(conn, conn) }
}

// serveForward stands in for OpenSSH after the fake ssh -O forward: it serves SOCKS on the port that the session
// asked for, and then lets the fake ssh return.
func serveForward(t *testing.T, dir string, accept func(string) func(net.Conn)) {
	t.Helper()
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		for {
			if port, err := os.ReadFile(filepath.Join(dir, "port")); err == nil {
				listener, err := net.Listen("tcp", "127.0.0.1:"+string(port))
				if err != nil {
					t.Error(err)
					return
				}
				fakeSOCKS(t, listener, accept)
				os.WriteFile(filepath.Join(dir, "ready"), nil, 0o600)
				return
			}
			select {
			case <-done:
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
}

// running reports whether the fake connection of a session is still a process.
func running(t *testing.T, dir string) bool {
	t.Helper()
	pid, err := strconv.Atoi(read(t, filepath.Join(dir, "master.pid")))
	if err != nil {
		t.Fatal(err)
	}
	return syscall.Kill(pid, 0) == nil
}

// sessionDirectory is the directory of the session that the fake ssh was started for.
func sessionDirectory(t *testing.T, dir string) string {
	t.Helper()
	arguments := strings.Split(read(t, filepath.Join(dir, "master.args")), "\n")
	return filepath.Dir(arguments[slices.Index(arguments, "-S")+1])
}

func TestOpen(t *testing.T) {
	dir := fakeSSH(t)
	serveForward(t, dir, echo)
	client := &Client{SSHHost: "perimeter", SSHConfig: "/etc/perimeter/ssh_config", Timeout: 5 * time.Second}
	session, err := Open(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	directory := session.Directory()
	if info, err := os.Stat(directory); err != nil || info.Mode().Perm() != 0o700 || filepath.Dir(directory) != "/tmp" {
		t.Errorf("session directory %s: %v, %v", directory, info, err)
	}
	wantMaster := "-T -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=yes -o PermitLocalCommand=no -o ForwardAgent=no -o ForwardX11=no" +
		" -F /etc/perimeter/ssh_config -S " + directory + "/ssh -o ControlMaster=yes -o ControlPersist=no -o ClearAllForwardings=yes" +
		" -o ServerAliveInterval=15 -o ServerAliveCountMax=2 -N -- perimeter"
	if got := strings.Join(strings.Fields(read(t, filepath.Join(dir, "master.args"))), " "); got != wantMaster {
		t.Errorf("connection started with %q, want %q", got, wantMaster)
	}
	wantForward := "-F /dev/null -S " + directory + "/ssh -O forward -o ExitOnForwardFailure=yes -D 127.0.0.1:" + strconv.Itoa(session.SOCKSPort()) + " -- perimeter"
	if got := strings.Join(strings.Fields(read(t, filepath.Join(dir, "control.args"))), " "); got != wantForward {
		t.Errorf("forward asked with %q, want %q", got, wantForward)
	}
	if err := session.Check(); err != nil {
		t.Errorf("Check = %v", err)
	}

	// A request during the session shares its connection.
	write(t, filepath.Join(dir, "response"), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
	if _, err := client.Call(context.Background(), "GET", "/connections", nil); err != nil {
		t.Fatal(err)
	}
	if got := read(t, filepath.Join(dir, "request.args")); !strings.Contains(got, "-S\n"+directory+"/ssh\n-o\nControlMaster=no\n") {
		t.Errorf("request during a session ran ssh with %q", got)
	}

	conn, err := session.Dial("github.perimeter", 80)
	if err != nil {
		t.Fatal(err)
	}
	conn.Write([]byte("ping"))
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil || string(reply) != "ping" {
		t.Errorf("stream answered %q, %v", reply, err)
	}

	session.Close()
	if _, err := conn.Read(reply); err == nil {
		t.Error("stream outlived its session")
	}
	if _, err := os.Stat(directory); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("session directory after Close: %v", err)
	}
	if running(t, dir) {
		t.Error("ssh outlived its session")
	}
	if got := strings.Join(client.ssh(false), " "); !strings.Contains(got, "-S none") {
		t.Errorf("after the session, requests run %q", got)
	}
	if err := session.Check(); err == nil || err.Error() != "SSH tunnel stopped: -15" {
		t.Errorf("Check after Close = %v", err)
	}
	if _, err := session.Dial("github.perimeter", 80); err == nil {
		t.Error("Dial after Close succeeded")
	}
}

func TestOpenFailures(t *testing.T) {
	interrupted := errors.New("interrupted")
	tests := []struct {
		name    string
		files   map[string]string
		timeout time.Duration
		cancel  bool
		wantErr string
	}{
		{name: "ssh ends", files: map[string]string{"master.stderr": "perimeter@10.0.0.1: Permission denied (publickey).\n"}, timeout: 5 * time.Second,
			wantErr: "SSH tunnel stopped: perimeter@10.0.0.1: Permission denied (publickey)."},
		{name: "no control socket", files: map[string]string{"hang": ""}, timeout: 200 * time.Millisecond,
			wantErr: "SSH setup timed out; check the endpoint, paired key and pinned host key"},
		{name: "check refused", files: map[string]string{"check.stderr": "Control socket connect: Connection refused\n"}, timeout: 5 * time.Second,
			wantErr: "SSH check failed: Control socket connect: Connection refused"},
		{name: "forward refused", files: map[string]string{"forward.stderr": "mux_client_forward: forwarding request failed: Port forwarding failed\n", "ready": ""}, timeout: 5 * time.Second,
			wantErr: "SSH forward failed: mux_client_forward: forwarding request failed: Port forwarding failed"},
		{name: "context ends before the control socket", files: map[string]string{"hang": ""}, timeout: time.Minute, cancel: true, wantErr: "interrupted"},
		{name: "context ends during the forward", timeout: time.Minute, cancel: true, wantErr: "interrupted"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := fakeSSH(t)
			for file, content := range test.files {
				write(t, filepath.Join(dir, file), content)
			}
			ctx, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)
			if test.cancel {
				time.AfterFunc(300*time.Millisecond, func() { cancel(interrupted) })
			}
			started := time.Now()
			client := &Client{SSHHost: "perimeter", Timeout: test.timeout}
			session, err := Open(ctx, client)
			if err == nil || session != nil || err.Error() != test.wantErr {
				t.Fatalf("Open = %v, %v, want error %q", session, err, test.wantErr)
			}
			if test.cancel && err != interrupted {
				t.Errorf("Open = %v, want the cause of the context", err)
			}
			if elapsed := time.Since(started); elapsed > 10*time.Second {
				t.Errorf("Open gave up after %v", elapsed)
			}
			if running(t, dir) {
				t.Error("ssh outlived the failed Open")
			}
			if _, err := os.Stat(sessionDirectory(t, dir)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("session directory after the failed Open: %v", err)
			}
			if got := strings.Join(client.ssh(false), " "); !strings.Contains(got, "-S none") {
				t.Errorf("after the failed Open, requests run %q", got)
			}
		})
	}
}

func TestCheckReportsLostConnection(t *testing.T) {
	dir := fakeSSH(t)
	serveForward(t, dir, echo)
	session, err := Open(context.Background(), &Client{SSHHost: "perimeter", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	session.log.WriteString("client_loop: send disconnect: Broken pipe\n")
	session.master.Process.Kill()
	<-session.exited
	if err := session.Check(); err == nil || err.Error() != "SSH tunnel stopped: client_loop: send disconnect: Broken pipe" {
		t.Errorf("Check = %v", err)
	}
}

func TestDialRoutes(t *testing.T) {
	connection := func(name string, hosts []string, origins ...string) agent.Connection {
		c := agent.Connection{Name: name, Hosts: hosts}
		for _, origin := range origins {
			c.Slots = append(c.Slots, agent.Slot{Origin: origin})
		}
		return c
	}
	routes := []agent.Connection{
		connection("github", []string{"*.github.com", "github.com"}, "https://api.github.com"),
		connection("uploads", []string{"uploads.github.com"}),
		connection("registry", nil, "https://registry.example.com:8443", "https://plain.example.com"),
		connection("one", []string{"*.shared.example.com"}),
		connection("two", []string{"*.shared.example.com"}),
		connection("wide", []string{"*.example.org"}),
		connection("narrow", nil, "https://api.example.org"),
	}
	tests := []struct {
		name    string
		routes  []agent.Connection
		host    string
		port    int
		want    string
		wantErr string
	}{
		{name: "no selection leaves the choice to the Perimeter", host: "API.GitHub.com", port: 443, want: "API.GitHub.com:443"},
		{name: "origin of a slot", routes: routes, host: "api.github.com", port: 443, want: "github.perimeter:443"},
		{name: "name in any case", routes: routes, host: "API.GitHub.com", port: 443, want: "github.perimeter:443"},
		{name: "pattern of hosts", routes: routes, host: "raw.github.com", port: 443, want: "github.perimeter:443"},
		{name: "pattern of hosts on port 80", routes: routes, host: "github.com", port: 80, want: "github.perimeter:80"},
		{name: "longest pattern", routes: routes, host: "uploads.github.com", port: 443, want: "uploads.perimeter:443"},
		{name: "patterns cover the web ports only", routes: routes, host: "raw.github.com", port: 8443, want: "raw.github.com:8443"},
		{name: "origin with a port", routes: routes, host: "registry.example.com", port: 8443, want: "registry.perimeter:8443"},
		{name: "origin on another port", routes: routes, host: "registry.example.com", port: 443, want: "registry.example.com:443"},
		{name: "origin without a port means 443", routes: routes, host: "plain.example.com", port: 443, want: "registry.perimeter:443"},
		{name: "origin beats a shorter pattern", routes: routes, host: "api.example.org", port: 443, want: "narrow.perimeter:443"},
		{name: "two connections", routes: routes, host: "a.shared.example.com", port: 443,
			wantErr: "ambiguous route to a.shared.example.com; select an HTTP connection with --connection NAME"},
		{name: "unknown host", routes: routes, host: "Example.net", port: 443, want: "example.net:443"},
		{name: "name of a connection", routes: routes, host: "Other.Perimeter", port: 80, want: "Other.Perimeter:80"},
		{name: "name outside ASCII", host: "Bücher.Example", port: 443, want: "xn--bcher-kva.example:443"},
		{name: "name with an underscore", host: "_Service.example", port: 443, want: "_Service.example:443"},
		{name: "IPv4 address", host: "192.0.2.7", port: 8080, want: "192.0.2.7:8080"},
		{name: "IPv6 address", host: "2001:db8::1", port: 443, want: "2001:db8::1:443"},
		{name: "name that has no ASCII form", host: "a\u0378.example", port: 443, wantErr: "invalid forwarding target"},
		{name: "name that is no text", host: "a\xff.example", port: 443, wantErr: "invalid forwarding target"},
		{name: "name too long", host: strings.Repeat("a.", 128), port: 443, wantErr: "invalid forwarding target"},
		{name: "port zero", host: "example.com", port: 0, wantErr: "invalid forwarding target"},
		{name: "port too large", host: "example.com", port: 65536, wantErr: "invalid forwarding target"},
		{name: "refused", host: "refused.example", port: 443,
			wantErr: "the Perimeter refused refused.example:443; check connection access and readiness, or select one with --connection NAME"},
	}
	asked := make(chan string, 1)
	session := testSession(t, "", func(target string) func(net.Conn) {
		if strings.HasPrefix(target, "refused.") {
			return nil
		}
		asked <- target
		return echo(target)
	})
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			session.routes = test.routes
			conn, err := session.Dial(test.host, test.port)
			if test.wantErr != "" {
				if err == nil || err.Error() != test.wantErr {
					t.Fatalf("Dial = %v, want error %q", err, test.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if got := <-asked; got != test.want {
				t.Errorf("Dial asked for %s, want %s", got, test.want)
			}
		})
	}
	if len(session.active) != 0 {
		t.Errorf("%d streams are left after each one closed", len(session.active))
	}
}
