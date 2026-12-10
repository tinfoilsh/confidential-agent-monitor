package connector

import (
	"context"
	"io"
	"sync"
)

// Stream is how long a connection's approvals last. It closes the connections first and ends the context only then, so nothing still in flight reaches the agent or the server once the approvals describing it have ended.
type Stream struct {
	context.Context
	cancel context.CancelFunc
	stop   func() bool
	once   sync.Once
	mu     sync.Mutex
	closed bool
	conns  []io.Closer
}

// NewStream starts a stream that ends when ctx does or Close is called, closing conns as it ends.
func NewStream(ctx context.Context, conns ...io.Closer) *Stream {
	s := &Stream{conns: conns}
	s.Context, s.cancel = context.WithCancel(context.WithoutCancel(ctx))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stop = context.AfterFunc(ctx, s.Close)
	return s
}

// Add closes c when the stream ends, or at once if it has.
func (s *Stream) Add(c io.Closer) {
	s.mu.Lock()
	closed := s.closed
	if !closed {
		s.conns = append(s.conns, c)
	}
	s.mu.Unlock()
	if closed {
		c.Close()
	}
}

// Close closes the stream's connections in the order they were added, then ends its context; a concurrent Close returns once both are done.
func (s *Stream) Close() {
	s.once.Do(func() {
		s.mu.Lock()
		conns, stop := s.conns, s.stop
		s.closed, s.conns = true, nil
		s.mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
		stop()
		s.cancel()
	})
}
