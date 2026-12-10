package signer_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"testing"

	"github.com/tinfoilsh/confidential-agent-monitor/connector/signer"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector/connectortest"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	signAuth = iota
	signFile
	signRefused
	list
	kinds
)

const signResponse = 14

// hooked runs write before each Write.
type hooked struct {
	net.Conn
	write func([]byte)
}

func (h hooked) Write(p []byte) (int, error) {
	h.write(p)
	return h.Conn.Write(p)
}

func sshsig(namespace string) []byte {
	return ssh.Marshal(struct {
		Magic     [6]byte
		Namespace string
		Rest      []byte `ssh:"rest"`
	}{[6]byte([]byte("SSHSIG")), namespace, nil})
}

// FuzzSSHAgentSignatures asks the agent for signatures: each must reach the agent while the approval for it is held, and none may be held once a later reply has arrived.
func FuzzSSHAgentSignatures(f *testing.F) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		f.Fatal(err)
	}
	secret := func(context.Context, string) (string, error) { return string(pem.EncodeToMemory(block)), nil }
	f.Add([]byte{signAuth})
	f.Add([]byte{signFile, signRefused, list})
	f.Fuzz(func(t *testing.T, trace []byte) {
		gate := &connectortest.Gate{Refuse: func(o facts.Observation) bool {
			details, _ := facts.JSON[signer.Details](o.Details)
			return details.Sign.Namespace == "refused"
		}}
		held := func() int {
			n := 0
			for _, a := range gate.Approvals() {
				if a.Held {
					n++
				}
			}
			return n
		}
		client, conn := net.Pipe()
		defer client.Close()
		agentSide := hooked{conn, func(p []byte) {
			if len(p) > 0 && p[0] == signResponse && held() == 0 {
				t.Error("a signature reached the agent with no approval held for it")
			}
		}}
		done := make(chan struct{})
		go func() {
			defer close(done)
			(&signer.SSHAgent{Credentials: []string{"key"}}).Handler(secret)(t.Context(), agentSide, "", connector.Target{}, gate.Gate)
		}()
		defer func() { client.Close(); <-done }()
		keys := agent.NewClient(client)
		public, err := ssh.NewPublicKey(key.Public())
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range trace {
			switch int(b) % kinds {
			case signAuth:
				data := ssh.Marshal(struct {
					Session []byte
					Type    byte
					User    string
				}{[]byte("session"), 50, "user"})
				if _, err := keys.Sign(public, data); err != nil {
					t.Fatal(err)
				}
			case signFile:
				if _, err := keys.Sign(public, sshsig("file")); err != nil {
					t.Fatal(err)
				}
			case signRefused:
				if _, err := keys.Sign(public, sshsig("refused")); err == nil {
					t.Fatal("a refused signature was made")
				}
			case list:
				if _, err := keys.List(); err != nil {
					t.Fatal(err)
				}
			}
		}
		if _, err := keys.List(); err != nil {
			t.Fatal(err)
		}
		if n := held(); n > 0 {
			t.Errorf("%d approvals are held after every signature was delivered", n)
		}
	})
}
