package udp_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"

	"github.com/tinfoilsh/confidential-agent-monitor/connector/udp"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector/connectortest"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"github.com/tinfoilsh/confidential-agent-monitor/core/transport/netx"
)

const (
	send = iota
	refuse
	hangUp
	kinds
)

var last = []byte("last")

// hooked runs write before each Write and close before Close.
type hooked struct {
	net.Conn
	write func([]byte)
	close func()
}

func (h hooked) Write(p []byte) (int, error) {
	if h.write != nil {
		h.write(p)
	}
	return h.Conn.Write(p)
}

func (h hooked) Close() error {
	if h.close != nil {
		h.close()
	}
	return h.Conn.Close()
}

// FuzzReplies sends datagrams through the connector to an echo server: an approval must be held whenever a reply reaches the agent, including one arriving as the connector closes the upstream socket.
func FuzzReplies(f *testing.F) {
	f.Add([]byte{send, refuse})
	f.Fuzz(func(t *testing.T, trace []byte) {
		server, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		go func() {
			datagram := make([]byte, 1<<16)
			for {
				n, from, err := server.ReadFrom(datagram)
				if err != nil {
					return
				}
				server.WriteTo(datagram[:n], from)
			}
		}()
		gate := &connectortest.Gate{Refuse: func(o facts.Observation) bool {
			details, _ := facts.JSON[udp.Details](o.Details)
			return string(details.UDP.Payload) == "refused"
		}}
		var hungUp atomic.Bool
		delivered := make(chan struct{}, 1)
		client, conn := net.Pipe()
		agent := hooked{Conn: conn, write: func(p []byte) {
			held := 0
			for _, a := range gate.Approvals() {
				if a.Held {
					held++
				}
			}
			if held == 0 {
				t.Errorf("reply %q reached the agent with no approval held", p)
			}
			// Only the datagram being answered and one allowed after it can still hold approvals.
			if held > 2 {
				t.Errorf("reply %q reached the agent with %d approvals held", p, held)
			}
			if bytes.HasSuffix(p, last) {
				delivered <- struct{}{}
			}
		}}
		dial := func(ctx context.Context, network, address string) (net.Conn, error) {
			up, err := new(net.Dialer).DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return hooked{Conn: up, close: func() {
				if !hungUp.Load() {
					server.WriteTo(last, up.LocalAddr())
					<-delivered
				}
			}}, nil
		}
		target := connector.Target{Host: "127.0.0.1", Port: uint32(server.LocalAddr().(*net.UDPAddr).Port)}
		done := make(chan struct{})
		go func() {
			defer close(done)
			udp.Handler(func(connector.Target) int { return 0 }, dial)(t.Context(), agent, "", target, gate.Gate)
		}()
		go io.Copy(io.Discard, client)
		datagrams := netx.Datagrams(client)
		for _, b := range trace {
			switch int(b) % kinds {
			case send:
				datagrams.Write([]byte("datagram"))
			case refuse:
				if _, err := datagrams.Write([]byte("refused")); err == nil {
					<-done
				}
			case hangUp:
				hungUp.Store(true)
				client.Close()
			}
		}
		hungUp.Store(true)
		client.Close()
		<-done
	})
}
