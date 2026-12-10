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

// Gate decides event and, if it is allowed, runs effect while holding the decision; it returns effect's error, or a RefusedError when effect did not run.
type Gate = func(ctx context.Context, event facts.Event, effect func() error) error

// RefusedError is what a Gate returns when it does not run effect.
type RefusedError struct{ Err error }

func (e RefusedError) Error() string { return e.Err.Error() }

// Hold decides event and keeps the decision until scope ends, for effects that outlive the call, such as a session or a subscription.
func Hold(scope context.Context, gate Gate, event facts.Event) error {
	held, refused := make(chan struct{}), make(chan error, 1)
	go func() { refused <- gate(scope, event, func() error { close(held); <-scope.Done(); return nil }) }()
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
