// Package connectortest checks a connector against the rule its gate states: whatever reaches the server or the agent is described by an approval still held.
package connectortest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
)

const startTimeout = 10 * time.Second

var errRefused = errors.New("refused by the test policy")

// Gate approves every event Refuse does not match, and keeps each approval with the context that holds it.
type Gate struct {
	Refuse    func(facts.Observation) bool
	mu        sync.Mutex
	approvals []approval
	problems  []error
}

type approval struct {
	facts.Observation
	held context.Context
}

// Approval is what the policy allowed, and whether the connector still holds it.
type Approval struct {
	facts.Observation
	Held bool
}

func (g *Gate) Gate(op context.Context, e facts.Event) error {
	o, err := e.Decode()
	if err != nil {
		return err
	}
	if g.Refuse != nil && g.Refuse(o) {
		return errRefused
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.approvals = append(g.approvals, approval{o, op})
	return nil
}

// Approvals returns every approval in order. An effect no held approval describes would survive a policy change that refuses it.
func (g *Gate) Approvals() []Approval {
	g.mu.Lock()
	defer g.mu.Unlock()
	approvals := make([]Approval, len(g.approvals))
	for i, a := range g.approvals {
		approvals[i] = Approval{a.Observation, a.held.Err() == nil}
	}
	return approvals
}

// Holds reports whether an approval still held matches.
func (g *Gate) Holds(match func(Approval) bool) bool {
	return slices.ContainsFunc(g.Approvals(), func(a Approval) bool { return a.Held && match(a) })
}

// Stray returns the approvals still held that expected does not account for, once a barrier shows the server has answered everything sent.
func (g *Gate) Stray(expected func(Approval) bool) []Approval {
	return slices.DeleteFunc(g.Approvals(), func(a Approval) bool { return !a.Held || expected(a) })
}

// Fail records a problem, such as one a test server finds in what reaches it.
func (g *Gate) Fail(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.problems = append(g.problems, err)
}

// Report fails t with every problem recorded. Call it once the connector has stopped, since it can write until then.
func (g *Gate) Report(t testing.TB) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, err := range g.problems {
		t.Error(err)
	}
}

// Watch checks each Write to conn before it happens, and records what check finds once any of it is written: bytes that never left reach no one, and their approval may have ended because the connection did.
func (g *Gate) Watch(conn net.Conn, check func([]byte) error) net.Conn {
	return &watched{conn, check, g}
}

type watched struct {
	net.Conn
	check func([]byte) error
	gate  *Gate
}

func (w *watched) Write(p []byte) (int, error) {
	problem := w.check(p)
	n, err := w.Conn.Write(p)
	if n > 0 && problem != nil {
		w.gate.Fail(problem)
	}
	return n, err
}

// Shared returns the address of a server the fuzzing coordinator starts once. Workers find it in an environment variable, since they are stopped without cleaning up, and a server one of them started would hang the coordinator on the pipes it inherited.
func Shared(f *testing.F, name string, start func() string) string {
	variable := "CONNECTORTEST_" + strings.ToUpper(name) + "_ADDRESS"
	if address := os.Getenv(variable); address != "" {
		return address
	}
	address := start()
	f.Setenv(variable, address)
	return address
}

// Run starts a server, skipping f when its command is not installed, and returns once address accepts connections; the server stops when f ends.
func Run(f *testing.F, address string, args ...string) {
	if _, err := exec.LookPath(args[0]); err != nil {
		f.Skip(args[0] + " is not installed")
	}
	server := exec.Command(args[0], args[1:]...)
	if err := server.Start(); err != nil {
		f.Fatal(err)
	}
	var exitErr error
	exited := make(chan struct{})
	go func() { exitErr = server.Wait(); close(exited) }()
	f.Cleanup(func() { server.Process.Kill(); <-exited })
	for deadline := time.Now().Add(startTimeout); ; time.Sleep(10 * time.Millisecond) {
		select {
		case <-exited:
			f.Fatalf("%s exited: %v", args[0], exitErr)
		default:
		}
		conn, err := net.Dial("tcp", address)
		if err == nil {
			conn.Close()
			return
		}
		if time.Now().After(deadline) {
			f.Fatal(err)
		}
	}
}

// FreeAddress returns a loopback address with a port nothing listens on.
func FreeAddress(f *testing.F) string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().String()
}

// Certificate returns a self-signed certificate and key for localhost, for a test server a connector reaches over TLS.
func Certificate() (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}
