package connector

import (
	"context"
	"encoding/json"
	"net"
	"net/http"

	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
)

type Target struct {
	// Network is "tcp", or "udp" for a stream that carries each datagram after its length.
	Network string
	// Host is empty for a stream addressed by its connection's name.
	Host string
	Port uint32
}

// Gate decides event and, if it is allowed, runs effect while holding the decision; it returns nil exactly when effect ran.
type Gate = func(ctx context.Context, event facts.Event, effect func()) error

// Hold decides event and keeps the decision until scope ends, for effects that outlive the call, such as a session or a subscription.
func Hold(scope context.Context, gate Gate, event facts.Event) error {
	held, refused := make(chan struct{}), make(chan error, 1)
	go func() { refused <- gate(scope, event, func() { close(held); <-scope.Done() }) }()
	select {
	case <-held:
		return nil
	case err := <-refused:
		return err
	}
}

type Serve = func(ctx context.Context, conn net.Conn, name string, target Target, gate Gate)

type Instance struct {
	Serve   Serve
	Close   func() error
	Ready   func() error
	Details json.RawMessage
	Control http.Handler
}
