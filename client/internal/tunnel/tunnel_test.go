package tunnel

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/client/agent"
)

// fakeSSH puts a program called ssh alone on PATH and returns its directory, where the program finds what to answer
// and records how it was run. It also stands in for the connection of a session and for ssh -O.
func fakeSSH(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	// The script names its tools by their paths, since PATH holds nothing but the fakes.
	script := "#!/bin/sh\nD='" + dir + "'\n"
	for _, tool := range []string{"mv", "cat", "sleep", "tr", "head"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			t.Skip(err)
		}
		script += tool + "='" + path + "'\n"
	}
	script += `printf '%s\n' "$@" > "$D/args.$$"
mode=request control= action= forward=
while [ $# -gt 0 ]; do
	case "$1" in
	-S) control=$2; shift ;;
	-O) mode=control action=$2; shift ;;
	-D) forward=$2; shift ;;
	-N) mode=master ;;
	esac
	shift
done
$mv "$D/args.$$" "$D/$mode.args"
case "$mode" in
master)
	printf '%s' "$$" > "$D/master.pid"
	[ -f "$D/master.stderr" ] && { $cat "$D/master.stderr" >&2; exit 255; }
	[ -f "$D/hang" ] || : > "$control"
	exec $sleep 600 ;;
control)
	if [ "$action" = forward ]; then
		printf '%s' "${forward##*:}" > "$D/port.new"
		$mv "$D/port.new" "$D/port"
		while [ ! -e "$D/ready" ]; do $sleep 0.01; done
	fi
	[ -f "$D/$action.stderr" ] && { $cat "$D/$action.stderr" >&2; exit 255; }
	exit 0 ;;
esac
printf '%s' "$MARKER" > "$D/marker"
[ -f "$D/hang" ] && exec $sleep 600
length=0
while IFS= read -r line; do
	line=$(printf '%s' "$line" | $tr -d '\r')
	printf '%s\n' "$line" >> "$D/request"
	case "$line" in
	"Content-Length: "*) length=${line#Content-Length: } ;;
	"") break ;;
	esac
done
[ "$length" -gt 0 ] && $head -c "$length" >> "$D/request"
[ -f "$D/response" ] && $cat "$D/response"
[ -f "$D/linger" ] && exec $sleep 600
[ -f "$D/stderr" ] && $cat "$D/stderr" >&2
[ -f "$D/status" ] && exit "$($cat "$D/status")"
exit 0
`
	write(t, filepath.Join(dir, "ssh"), script)
	if err := os.Chmod(filepath.Join(dir, "ssh"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	return dir
}

func write(t *testing.T, file, content string) {
	t.Helper()
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, file string) string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// fakeSOCKS serves SOCKS5 on listener as OpenSSH does for ssh -D. accept gets the host:port that a client asks for,
// and returns what serves the connection, or nil to refuse it.
func fakeSOCKS(t *testing.T, listener net.Listener, accept func(target string) func(net.Conn)) int {
	t.Helper()
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				greeting, head := make([]byte, 3), make([]byte, 4)
				if _, err := io.ReadFull(conn, greeting); err != nil || !bytes.Equal(greeting, []byte{5, 1, 0}) {
					return
				}
				conn.Write([]byte{5, 0})
				if _, err := io.ReadFull(conn, head); err != nil || !bytes.Equal(head[:3], []byte{5, 1, 0}) {
					return
				}
				size := map[byte]int{1: net.IPv4len, 4: net.IPv6len}[head[3]]
				if head[3] == 3 {
					length := make([]byte, 1)
					if _, err := io.ReadFull(conn, length); err != nil {
						return
					}
					size = int(length[0])
				}
				address := make([]byte, size+2)
				if _, err := io.ReadFull(conn, address); err != nil {
					return
				}
				host := string(address[:size])
				if head[3] != 3 {
					host = net.IP(address[:size]).String()
				}
				serve := accept(fmt.Sprintf("%s:%d", host, binary.BigEndian.Uint16(address[size:])))
				if serve == nil {
					conn.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				serve(conn)
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

func listenLoopback(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

// fakeAPI answers the agent API's list of connections with a fixed text.
type fakeAPI string

func (f fakeAPI) Call(_ context.Context, method, path string, _ []byte) ([]byte, error) {
	if method != "GET" || path != "/connections" {
		return nil, fmt.Errorf("unexpected request %s %s", method, path)
	}
	return []byte(f), nil
}

// testSession is a session without SSH: its agent API answers listing, and its SOCKS port is a fake that accept
// decides for.
func testSession(t *testing.T, listing string, accept func(target string) func(net.Conn)) *Session {
	t.Helper()
	s := &Session{
		client:    &Client{SSHHost: "perimeter", Timeout: 5 * time.Second},
		api:       agent.API{Caller: fakeAPI(listing)},
		directory: t.TempDir(),
		active:    map[*net.TCPConn]struct{}{},
	}
	if accept != nil {
		s.socksPort = fakeSOCKS(t, listenLoopback(t), accept)
	}
	t.Cleanup(s.Close)
	return s
}

func testCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Perimeter test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// listingOf is the agent API's answer that lists connections, each one written as JSON.
func listingOf(t *testing.T, ca string, connections ...string) string {
	t.Helper()
	listing, err := json.Marshal(map[string]any{"ca": ca, "connections": json.RawMessage("[" + strings.Join(connections, ",") + "]")})
	if err != nil {
		t.Fatal(err)
	}
	return string(listing)
}

func TestCall(t *testing.T) {
	dir := fakeSSH(t)
	write(t, filepath.Join(dir, "response"), "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}")
	client := &Client{SSHHost: "perimeter", SSHConfig: "/etc/perimeter/ssh_config", Timeout: 5 * time.Second, Env: []string{"MARKER=from the client"}}
	reply, err := client.Call(context.Background(), "POST", "/policy/proposals", []byte(`{"reason":"x"}`))
	if err != nil || string(reply) != `{"ok":true}` {
		t.Fatalf("Call = %q, %v", reply, err)
	}
	wantRequest := "POST /policy/proposals HTTP/1.1\nHost: agent.perimeter\nUser-Agent: Go-http-client/1.1\nConnection: close\n" +
		"Content-Length: 14\nContent-Type: application/json\n\n{\"reason\":\"x\"}"
	if got := read(t, filepath.Join(dir, "request")); got != wantRequest {
		t.Errorf("request = %q, want %q", got, wantRequest)
	}
	wantArgs := "-T -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=yes -o PermitLocalCommand=no -o ForwardAgent=no -o ForwardX11=no" +
		" -F /etc/perimeter/ssh_config -S none -o ControlMaster=no -o ClearAllForwardings=yes -W agent.perimeter:80 -- perimeter"
	if got := strings.Join(strings.Fields(read(t, filepath.Join(dir, "request.args"))), " "); got != wantArgs {
		t.Errorf("arguments = %q, want %q", got, wantArgs)
	}
	if got := read(t, filepath.Join(dir, "marker")); got != "from the client" {
		t.Errorf("ssh ran with MARKER=%q, want the client's environment", got)
	}

	// Without an environment of its own, ssh inherits this process's.
	t.Setenv("MARKER", "inherited")
	client.Env = nil
	if _, err := client.Call(context.Background(), "GET", "/connections", nil); err != nil {
		t.Fatal(err)
	}
	if got := read(t, filepath.Join(dir, "marker")); got != "inherited" {
		t.Errorf("ssh ran with MARKER=%q, want the inherited one", got)
	}
}

func TestCallAnswers(t *testing.T) {
	const hint = "\nCheck your SSH alias: HostName must contain only the hostname; set Port separately." +
		"\nThe Perimeter defaults to SSH port 2223. Port 8080 is the owner web API."
	tests := []struct {
		name                     string
		response, stderr, status string
		want, wantErr            string
	}{
		{name: "body to the end of the stream", response: "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nall of it", want: "all of it"},
		{name: "chunked body", response: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n", want: "abcde"},
		{name: "no content", response: "HTTP/1.1 204 No Content\r\n\r\n", want: ""},
		{name: "refused by the Perimeter", response: "HTTP/1.1 403 Forbidden\r\nContent-Length: 10\r\n\r\n denied \r\n", wantErr: "HTTP 403: denied"},
		{name: "redirect", response: "HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n", wantErr: "HTTP 302: "},
		{name: "no connection", stderr: "ssh: connect to host 10.0.0.1 port 22: Connection refused\n", status: "255",
			wantErr: "request to agent.perimeter failed: ssh: connect to host 10.0.0.1 port 22: Connection refused"},
		{name: "port in the host name", stderr: "ssh: Could not resolve hostname example.com:2223: Name or service not known\n", status: "255",
			wantErr: "request to agent.perimeter failed: ssh: Could not resolve hostname example.com:2223: Name or service not known" + hint},
		{name: "no answer and no message", status: "255", wantErr: "request to agent.perimeter failed: unexpected EOF"},
		{name: "answer cut short", response: "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc", wantErr: "request to agent.perimeter failed: unexpected EOF"},
		{name: "ssh fails after the answer", response: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", stderr: "channel closed\n", status: "1",
			wantErr: "SSH connection failed: channel closed. Check the 'perimeter' SSH configuration"},
		{name: "ssh fails without a message", response: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", status: "3",
			wantErr: "SSH connection failed: 3. Check the 'perimeter' SSH configuration"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := fakeSSH(t)
			for file, content := range map[string]string{"response": test.response, "stderr": test.stderr, "status": test.status} {
				if content != "" {
					write(t, filepath.Join(dir, file), content)
				}
			}
			client := &Client{SSHHost: "perimeter", Timeout: 5 * time.Second}
			reply, err := client.Call(context.Background(), "GET", "/connections", nil)
			if test.wantErr != "" {
				if err == nil || err.Error() != test.wantErr {
					t.Fatalf("Call = %q, %v, want error %q", reply, err, test.wantErr)
				}
			} else if err != nil || string(reply) != test.want {
				t.Fatalf("Call = %q, %v, want %q", reply, err, test.want)
			}
		})
	}
}

func TestCallEnds(t *testing.T) {
	dir := fakeSSH(t)
	write(t, filepath.Join(dir, "hang"), "")
	started := time.Now()
	client := &Client{SSHHost: "perimeter", Timeout: 200 * time.Millisecond}
	_, err := client.Call(context.Background(), "POST", "/policy/proposals", []byte("{}"))
	if err == nil || err.Error() != "request timed out; an action may have run. Inspect the browser before retrying" {
		t.Errorf("Call past its timeout = %v", err)
	}

	interrupted := errors.New("interrupted")
	ctx, cancel := context.WithCancelCause(context.Background())
	time.AfterFunc(100*time.Millisecond, func() { cancel(interrupted) })
	client.Timeout = time.Minute
	if _, err := client.Call(ctx, "GET", "/connections", nil); err != interrupted {
		t.Errorf("Call with an ended context = %v, want its cause", err)
	}
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Errorf("Call waited %v for an ssh that it should have killed", elapsed)
	}
}

func TestAnAnswerStandsWhenSSHOutlivesTheTimeLimit(t *testing.T) {
	dir := fakeSSH(t)
	write(t, filepath.Join(dir, "response"), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
	write(t, filepath.Join(dir, "linger"), "")
	client := &Client{SSHHost: "perimeter", Timeout: 300 * time.Millisecond}
	if content, err := client.Call(context.Background(), "POST", "/policy/proposals", []byte("{}")); err != nil || string(content) != "{}" {
		t.Errorf("Call = %q, %v", content, err)
	}
}

func TestSSHFailure(t *testing.T) {
	const hint = "\nCheck your SSH alias: HostName must contain only the hostname; set Port separately." +
		"\nThe Perimeter defaults to SSH port 2223. Port 8080 is the owner web API."
	for detail, want := range map[string]string{
		"ssh: Could not resolve hostname example.com:2223: Name or service not known": hint,
		"ssh: Could not resolve hostname example.com: Name or service not known":      "",
		"ssh: Could not resolve hostname fe80::1: nope":                               "",
		"other": "",
	} {
		if got := sshFailure(detail); got != detail+want {
			t.Errorf("sshFailure(%q) = %q", detail, got)
		}
	}
}
