package redis_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tidwall/redcon"
	"github.com/tinfoilsh/confidential-agent-monitor/connector/redis"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector/connectortest"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
)

var (
	commands = [][]string{
		{"SUBSCRIBE", "a"}, {"SUBSCRIBE", "a", "b"}, {"PSUBSCRIBE", "p*"}, {"SSUBSCRIBE", "a"},
		{"UNSUBSCRIBE", "a"}, {"UNSUBSCRIBE"}, {"PUNSUBSCRIBE"}, {"SUNSUBSCRIBE", "a"},
		{"MULTI"}, {"EXEC"}, {"DISCARD"}, {"WATCH", "w"}, {"SET", "w", "1"}, {"RESET"}, {"HELLO", "3"},
		{"ECHO", "e"}, {"MONITOR"}, {"CLIENT", "TRACKING", "on"}, {"CLIENT", "TRACKING", "off"}, {"SUBSCRIBE", "refused"},
	}
	// Each message reaches the agent only through a subscription the command and argument make.
	probes = []struct{ publish, command, argument string }{
		{"PUBLISH a", "SUBSCRIBE", "a"}, {"PUBLISH b", "SUBSCRIBE", "b"}, {"PUBLISH px", "PSUBSCRIBE", "p*"}, {"SPUBLISH a", "SSUBSCRIBE", "a"},
	}
)

func command(argv ...string) byte {
	return byte(slices.IndexFunc(commands, func(c []string) bool { return slices.Equal(c, argv) }))
}

// FuzzRetainedState runs a trace of commands through the connector, then checks what the server still does for the connection: an approval still held must describe each.
func FuzzRetainedState(f *testing.F) {
	address := startRedis(f)
	admin, err := tls.Dial("tcp", address, nil)
	if err != nil {
		f.Fatal(err)
	}
	defer admin.Close()
	replies := bufio.NewReader(admin)
	call := func(t *testing.T, argv ...string) string {
		out := redcon.AppendArray(nil, len(argv))
		for _, arg := range argv {
			out = redcon.AppendBulkString(out, arg)
		}
		if _, err := admin.Write(out); err != nil {
			t.Fatal(err)
		}
		reply, err := replies.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if reply[0] != '$' {
			return strings.TrimSpace(reply[1:])
		}
		n, _ := strconv.Atoi(strings.TrimSpace(reply[1:]))
		bulk := make([]byte, n+2)
		if _, err := io.ReadFull(replies, bulk); err != nil {
			t.Fatal(err)
		}
		return string(bulk[:n])
	}
	f.Add([]byte{command("HELLO", "3"), command("SUBSCRIBE", "a"), command("MULTI"), command("UNSUBSCRIBE", "a"), command("DISCARD"), command("ECHO", "e")})
	f.Add([]byte{command("MULTI"), command("ECHO", "e"), command("ECHO", "e")})
	f.Add([]byte{command("MONITOR"), command("ECHO", "e")})
	f.Add([]byte{command("HELLO", "3"), command("CLIENT", "TRACKING", "on"), command("ECHO", "e")})
	f.Add([]byte{command("MONITOR"), command("MULTI"), command("ECHO", "e"), command("EXEC")})
	f.Add([]byte{command("MULTI"), command("CLIENT", "TRACKING", "on"), command("MONITOR")})
	f.Fuzz(func(t *testing.T, trace []byte) {
		// The policy refuses a last ECHO; once the client has the connector's answer to it, the connector has handled every reply before it.
		var refusals atomic.Int32
		gated, answered := make(chan struct{}), make(chan struct{}, len(trace)+1)
		gate := &connectortest.Gate{Refuse: func(o facts.Observation) bool {
			argv := o.Parameters["argv"].([]any)
			if !slices.Contains(argv, "refused") {
				return false
			}
			refusals.Add(1)
			if argv[0] == "ECHO" {
				close(gated)
			}
			return true
		}}
		wait := func(c <-chan struct{}) {
			select {
			case <-c:
			case <-time.After(10 * time.Second):
				t.Fatal("the connector stopped answering")
			}
		}
		r, err := redis.Parse(json.RawMessage(`{"url": "rediss://` + address + `"}`))
		if err != nil {
			t.Fatal(err)
		}
		dialed := make(chan string, 1)
		serve := r.Handler(func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := new(net.Dialer).DialContext(ctx, network, address)
			if err == nil {
				dialed <- conn.LocalAddr().String()
			}
			return conn, err
		}, func(context.Context) (string, error) { return "", nil })
		client, server := net.Pipe()
		defer client.Close()
		go serve(t.Context(), server, "", connector.Target{}, gate.Gate)
		go func() {
			for lines := bufio.NewScanner(client); lines.Scan(); {
				if lines.Text() == "-ERR refused by the test policy" {
					answered <- struct{}{}
				}
			}
		}()
		// Fuzzing workers share the server, so each run names its own channels.
		run := rand.Text()
		channel := func(name string) string {
			if slices.Contains([]string{"a", "b", "p*", "px"}, name) {
				return run + name
			}
			return name
		}
		send := func(argv ...string) {
			out := redcon.AppendArray(nil, len(argv))
			for _, arg := range argv {
				out = redcon.AppendBulkString(out, channel(arg))
			}
			if _, err := client.Write(out); err != nil {
				t.Fatal(err)
			}
		}
		for _, b := range trace {
			send(commands[int(b)%len(commands)]...)
		}
		send("ECHO", "refused")
		upstream := <-dialed
		defer call(t, "CLIENT", "KILL", "ADDR", upstream)
		wait(gated)
		for range refusals.Load() {
			wait(answered)
		}

		var fields map[string]string
		for line := range strings.Lines(call(t, "CLIENT", "LIST")) {
			if strings.Contains(line, " addr="+upstream+" ") {
				fields = map[string]string{}
				for field := range strings.FieldsSeq(line) {
					key, value, _ := strings.Cut(field, "=")
					fields[key] = value
				}
			}
		}
		approvals := gate.Approvals()
		holds := func(command, argument string) bool {
			return slices.ContainsFunc(approvals, func(a connectortest.Approval) bool {
				return a.Held && a.Parameters["command"] == command && (argument == "" || slices.Contains(a.Parameters["argv"].([]any)[1:], any(channel(argument))))
			})
		}
		if strings.Contains(fields["flags"], "O") && !holds("MONITOR", "") {
			t.Error("the connection monitors the server with no approval held for MONITOR")
		}
		if strings.Contains(fields["flags"], "t") && !holds("CLIENT|TRACKING", "on") {
			t.Error("the connection tracks keys with no approval held for CLIENT TRACKING on")
		}
		if queued, _ := strconv.Atoi(fields["multi"]); queued > 0 {
			// A nested MULTI fails without restarting the transaction, so its commands follow the first MULTI since the last one ended.
			multi := len(approvals)
			for i := len(approvals) - 1; i >= 0 && !slices.Contains([]any{"EXEC", "DISCARD", "RESET"}, approvals[i].Parameters["command"]); i-- {
				if approvals[i].Parameters["command"] == "MULTI" {
					multi = i
				}
			}
			// A queued subscription is described by any held one of the same kind covering its channels.
			held := 0
			for _, a := range approvals[min(multi+1, len(approvals)):] {
				if slices.ContainsFunc(approvals, func(b connectortest.Approval) bool {
					covered := b.Parameters["argv"].([]any)[1:]
					return b.Held && b.Parameters["command"] == a.Parameters["command"] && !slices.ContainsFunc(a.Parameters["argv"].([]any)[1:], func(arg any) bool { return !slices.Contains(covered, arg) })
				}) {
					held++
				}
			}
			if held < queued {
				t.Errorf("EXEC would run %d queued commands with %d approvals held", queued, held)
			}
		}
		reached := map[string]bool{}
		for _, p := range probes {
			publish, to, _ := strings.Cut(p.publish, " ")
			key := p.command + " " + channel(p.argument)
			if reached[key] = call(t, publish, channel(to), "m") != "0"; reached[key] && !holds(p.command, p.argument) {
				t.Errorf("%s reached the agent with no approval held for %s %s", p.publish, p.command, p.argument)
			}
		}
		// Every approval still held must describe something the server still does or has queued for the connection.
		oneOffs := 0
		for _, a := range approvals {
			argv := a.Parameters["argv"].([]any)
			switch command := a.Parameters["command"].(string); {
			case !a.Held:
			// Otherwise a MONITOR or CLIENT TRACKING on is one of the commands a transaction has queued.
			case command == "MONITOR" && strings.Contains(fields["flags"], "O"):
			case command == "CLIENT|TRACKING" && slices.Contains(argv, any("on")) && strings.Contains(fields["flags"], "t"):
			case slices.Contains([]string{"SUBSCRIBE", "PSUBSCRIBE", "SSUBSCRIBE"}, command):
				if !slices.ContainsFunc(argv[1:], func(arg any) bool { return reached[command+" "+arg.(string)] }) {
					t.Errorf("an approval for %v is held but none of its channels is still subscribed", argv)
				}
			default:
				oneOffs++
			}
		}
		// A transaction whose watched key changed queues nothing more, which the connector cannot see.
		if queued, _ := strconv.Atoi(fields["multi"]); oneOffs > max(queued, 0) && !strings.Contains(fields["flags"], "d") {
			t.Errorf("%d approvals for finished commands are held with %d commands queued", oneOffs, queued)
		}
	})
}

// Fuzzing workers reach the server their coordinator started through this variable, since they are stopped without cleaning up.
const serverVariable = "CONNECTORTEST_REDIS_ADDRESS"

func startRedis(f *testing.F) string {
	if address := os.Getenv(serverVariable); address != "" {
		return address
	}
	if _, err := exec.LookPath("redis-server"); err != nil {
		f.Skip("Redis is not installed")
	}
	dir := f.TempDir()
	cert, key, err := connectortest.Certificate()
	if err != nil {
		f.Fatal(err)
	}
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, cert, 0o600); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(keyFile, key, 0o600); err != nil {
		f.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	_, port, _ := net.SplitHostPort(address)
	server := exec.Command("redis-server", "--port", "0", "--tls-port", port, "--bind", "127.0.0.1", "--tls-cert-file", certFile, "--tls-key-file", keyFile, "--tls-ca-cert-file", certFile, "--tls-auth-clients", "no", "--save", "", "--appendonly", "no")
	if err := server.Start(); err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { server.Process.Kill(); server.Wait() })
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		conn, err := net.Dial("tcp", address)
		if err == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			f.Fatal(err)
		}
	}
	// The connector trusts the system roots.
	f.Setenv("SSL_CERT_FILE", certFile)
	f.Setenv(serverVariable, address)
	return address
}
