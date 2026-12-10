package nats_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	nats "github.com/nats-io/nats.go"
	natsconnector "github.com/tinfoilsh/confidential-agent-monitor/connector/nats"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector/connectortest"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
)

var commands = []string{
	"SUB a 1", "SUB b 2", "SUB a q 3", "UNSUB 1", "UNSUB 2 1",
	"PUB a 1\r\nm", "PUB b r 1\r\nm", "HPUB a 18 19\r\nNATS/1.0\r\nH: v\r\n\r\nm",
	"publish a", "publish b", "PUB refused 1\r\nm", "PUB a 1\r\nm\r\nPUB a 1\r\nm",
}

func command(name string) byte { return byte(slices.Index(commands, name)) }

// hooked checks each Write before it happens, and passes what it finds to failed once the Write succeeds.
type hooked struct {
	net.Conn
	check  func([]byte) error
	failed func(error)
}

func (h *hooked) Write(p []byte) (int, error) {
	problem := h.check(p)
	n, err := h.Conn.Write(p)
	if err == nil && problem != nil {
		h.failed(problem)
	}
	return n, err
}

// FuzzRetainedState runs a trace of commands through the connector while another client publishes: whatever the connector writes to the server or delivers to the agent must be described by an approval still held.
func FuzzRetainedState(f *testing.F) {
	address := startNATS(f)
	publisher, err := nats.Connect("nats://" + address)
	if err != nil {
		f.Fatal(err)
	}
	defer publisher.Close()
	f.Add([]byte{command("PUB a 1\r\nm")})
	f.Add([]byte{command("SUB a 1"), command("publish a")})
	f.Add([]byte{command("PUB a 1\r\nm\r\nPUB a 1\r\nm")})
	f.Fuzz(func(t *testing.T, trace []byte) {
		// Fuzzing workers share the server, so each run names its own subjects.
		run := rand.Text()
		gate := &connectortest.Gate{Refuse: func(o facts.Observation) bool {
			return o.Parameters["subject"] == run+".refused"
		}}
		holds := func(command, subject string) bool {
			return slices.ContainsFunc(gate.Approvals(), func(a connectortest.Approval) bool {
				return a.Held && a.Parameters["command"] == command && a.Parameters["subject"] == subject
			})
		}
		var mu sync.Mutex
		var sent []byte
		var problems []error
		failed := func(err error) {
			mu.Lock()
			defer mu.Unlock()
			problems = append(problems, err)
		}
		upstream := func(p []byte) (problem error) {
			mu.Lock()
			defer mu.Unlock()
			sent = append(sent, p...)
			for {
				line, rest, found := bytes.Cut(sent, []byte("\r\n"))
				if !found {
					return problem
				}
				args := strings.Fields(string(line))
				switch args[0] {
				case "PUB", "HPUB":
					n, _ := strconv.Atoi(args[len(args)-1])
					if len(rest) < n+2 {
						return problem
					}
					rest = rest[n+2:]
					if !holds("publish", args[1]) {
						problem = fmt.Errorf("%s reached the server with no approval held for it", line)
					}
				case "SUB":
					if !holds("subscribe", args[1]) {
						problem = fmt.Errorf("%s reached the server with no approval held for it", line)
					}
				}
				sent = rest
			}
		}
		u, err := natsconnector.Parse(json.RawMessage(`{"url": "nats://` + address + `"}`))
		if err != nil {
			t.Fatal(err)
		}
		serve := u.Preauthenticated(func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := new(net.Dialer).DialContext(ctx, network, address)
			return &hooked{conn, upstream, failed}, err
		}, func(context.Context, string) (string, error) { return "", nil },
			natsconnector.Limits{Payload: 1 << 16, Line: 1 << 12, Subscriptions: 8, PendingMessages: 64, PendingBytes: 1 << 16, Timeout: 10 * time.Second}, "test")
		client, conn := net.Pipe()
		agent := &hooked{conn, func(p []byte) error {
			if args := strings.Fields(string(p)); len(args) > 1 && (args[0] == "MSG" || args[0] == "HMSG") && !holds("receive", args[1]) {
				return fmt.Errorf("a message on %s reached the agent with no approval held for it", args[1])
			}
			return nil
		}, failed}
		done := make(chan struct{})
		go func() {
			defer close(done)
			serve(t.Context(), agent, "", connector.Target{}, gate.Gate)
		}()
		pongs := make(chan struct{}, 1)
		go func() {
			for lines := bufio.NewScanner(client); lines.Scan(); {
				if lines.Text() == "PONG" {
					pongs <- struct{}{}
				}
			}
			close(pongs)
		}()
		defer func() {
			client.Close()
			<-done
			mu.Lock()
			defer mu.Unlock()
			for _, err := range problems {
				t.Error(err)
			}
		}()
		send := func(s string) error {
			_, err := client.Write([]byte(s + "\r\n"))
			return err
		}
		if send(`CONNECT {"verbose":false,"headers":true}`) != nil {
			t.Fatal("the connector refused to connect")
		}
		for _, b := range trace {
			c := commands[int(b)%len(commands)]
			if subject, ok := strings.CutPrefix(c, "publish "); ok {
				if err := publisher.Publish(run+"."+subject, []byte("m")); err != nil {
					t.Fatal(err)
				}
				continue
			}
			line, payload, published := strings.Cut(c, "\r\n")
			args := strings.Fields(line)
			if args[0] != "UNSUB" {
				args[1] = run + "." + args[1]
			}
			line = strings.Join(args, " ")
			if published {
				line += "\r\n" + payload
			}
			if send(line) != nil {
				return
			}
		}
		if send("PING") != nil {
			return
		}
		select {
		case <-pongs:
		case <-time.After(10 * time.Second):
			t.Fatal("the connector stopped answering")
		}
		for _, a := range gate.Approvals() {
			if a.Held && a.Parameters["command"] != "connect" && a.Parameters["command"] != "receive" {
				t.Errorf("an approval for %s %s is held after the server answered", a.Parameters["command"], a.Parameters["subject"])
			}
		}
	})
}

// Fuzzing workers reach the server their coordinator started through this variable, since they are stopped without cleaning up.
const serverVariable = "CONNECTORTEST_NATS_ADDRESS"

func startNATS(f *testing.F) string {
	if address := os.Getenv(serverVariable); address != "" {
		return address
	}
	if _, err := exec.LookPath("nats-server"); err != nil {
		f.Skip("nats-server is not installed")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	_, port, _ := net.SplitHostPort(address)
	server := exec.Command("nats-server", "-a", "127.0.0.1", "-p", port)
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
	f.Setenv(serverVariable, address)
	return address
}
