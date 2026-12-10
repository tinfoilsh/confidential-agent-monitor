package ssh_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"os/exec"
	"slices"
	"sync"
	"testing"

	sshconnector "github.com/tinfoilsh/confidential-agent-monitor/connector/ssh"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector/connectortest"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"golang.org/x/crypto/ssh"
)

var sessionRequests = []string{"env", "pty-req", "window-change", "signal"}

const (
	request = iota
	requestNoReply
	run
	runRefused
	runRejected
	kinds
)

// The server refuses to start this command.
const rejected = "echo rejected"

// serve answers session channels as sshd would, running each exec with sh; check sees each request as it arrives.
func serve(conn net.Conn, config *ssh.ServerConfig, check func(*ssh.Request)) {
	_, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, requests, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			defer ch.Close()
			for r := range requests {
				check(r)
				if r.Type != "exec" {
					r.Reply(true, nil)
					continue
				}
				var p struct{ Command string }
				ssh.Unmarshal(r.Payload, &p)
				if p.Command == rejected {
					r.Reply(false, nil)
					continue
				}
				r.Reply(true, nil)
				cmd := exec.Command("sh", "-c", p.Command)
				cmd.Stdout, cmd.Stderr = ch, ch.Stderr()
				status := uint32(0)
				if cmd.Run() != nil {
					status = 1
				}
				ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
				return
			}
		}()
	}
}

// pair connects two ends over loopback TCP, which buffers, unlike net.Pipe, so both SSH sides can send their version first.
func pair(t *testing.T) (net.Conn, net.Conn) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	return a, b
}

// FuzzSessionRequests sends session requests and commands through the connector: each must reach the server while an approval for it is held.
func FuzzSessionRequests(f *testing.F) {
	_, hostKey, _ := ed25519.GenerateKey(rand.Reader)
	host, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		f.Fatal(err)
	}
	_, userKey, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(userKey, "")
	if err != nil {
		f.Fatal(err)
	}
	private := string(pem.EncodeToMemory(block))
	config := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
	config.AddHostKey(host)
	f.Add([]byte{run, request})
	f.Add([]byte{request, runRefused})
	f.Add([]byte{requestNoReply, requestNoReply, run})
	f.Add([]byte{runRejected})
	f.Fuzz(func(t *testing.T, trace []byte) {
		gate := &connectortest.Gate{Refuse: func(o facts.Observation) bool { return o.Parameters["command"] == "echo refused" }}
		holds := func(action, command string) bool {
			return slices.ContainsFunc(gate.Approvals(), func(a connectortest.Approval) bool {
				return a.Held && a.Operation.Action == action && (command == "" || a.Parameters["command"] == command)
			})
		}
		var mu sync.Mutex
		var problems []error
		check := func(r *ssh.Request) {
			action, command := "session", ""
			if r.Type == "exec" {
				var p struct{ Command string }
				ssh.Unmarshal(r.Payload, &p)
				action, command = "run", p.Command
			}
			if !holds(action, command) {
				mu.Lock()
				defer mu.Unlock()
				problems = append(problems, fmt.Errorf("%s %s reached the server with no approval held for it", r.Type, command))
			}
		}
		var servers sync.WaitGroup
		defer func() {
			servers.Wait()
			mu.Lock()
			defer mu.Unlock()
			for _, err := range problems {
				t.Error(err)
			}
		}()
		dial := func(context.Context, string, string) (net.Conn, error) {
			client, server := pair(t)
			servers.Go(func() { serve(server, config, check) })
			return client, nil
		}
		c := &sshconnector.SSH{Host: "server.test", User: "agent", HostKey: string(ssh.MarshalAuthorizedKey(host.PublicKey()))}
		handler := c.Handler(dial, host, func(context.Context) (string, error) { return private, nil })
		agentSide, conn := pair(t)
		done := make(chan struct{})
		go func() {
			defer close(done)
			handler(t.Context(), conn, "", connector.Target{}, gate.Gate)
		}()
		defer func() { agentSide.Close(); <-done }()
		sc, chans, reqs, err := ssh.NewClientConn(agentSide, "monitor", &ssh.ClientConfig{User: "agent", HostKeyCallback: ssh.FixedHostKey(host.PublicKey())})
		if err != nil {
			t.Fatal(err)
		}
		client := ssh.NewClient(sc, chans, reqs)
		defer client.Close()
		session, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { session.Close() }()
		for i, b := range trace {
			switch int(b) % kinds {
			case request, requestNoReply:
				session.SendRequest(sessionRequests[i%len(sessionRequests)], int(b)%kinds == request, nil)
			case runRejected:
				if session.Start(rejected) == nil {
					t.Fatal("the server started a command it rejects")
				}
				// The channel answers requests in order, so once this one is answered the rejection has been handled.
				session.SendRequest("env", true, nil)
				if holds("run", rejected) {
					t.Error("an approval for a command the server rejected is still held")
				}
			case run, runRefused:
				command := "echo allowed"
				if int(b)%kinds == runRefused {
					command = "echo refused"
				}
				session.Run(command)
				session.Close()
				if session, err = client.NewSession(); err != nil {
					t.Fatal(err)
				}
			}
		}
		// A request still in flight when the agent hangs up reaches the server after the stream's approvals end; answered in order, this one waits out the rest.
		session.SendRequest("env", true, nil)
	})
}
