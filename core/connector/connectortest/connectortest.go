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
	"sync"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
)

var errRefused = errors.New("refused by the test policy")

// Gate approves every event Refuse does not match, and keeps each approval with the context that holds it.
type Gate struct {
	Refuse    func(facts.Observation) bool
	mu        sync.Mutex
	approvals []approval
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
