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

// An allowed event's operation lasts until end is called or ctx ends; end is never nil and has already run when err is set.
type Gate = func(ctx context.Context, event facts.Event) (end func(), err error)

type Serve = func(ctx context.Context, conn net.Conn, name string, target Target, gate Gate)

type Instance struct {
	Serve   Serve
	Close   func() error
	Ready   func() error
	Details json.RawMessage
	Control http.Handler
}
