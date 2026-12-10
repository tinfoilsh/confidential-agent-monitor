package worker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"github.com/tinfoilsh/confidential-agent-monitor/core/transport/netx"
)

type Limits struct {
	Upstreams         int
	Start, Handshake  time.Duration
	Credential, Sign  time.Duration
	Connections, Idle int
	PoolIdle          time.Duration
	Read, ServeIdle   time.Duration
	Drain             time.Duration
}

type dialFunc func(context.Context) (net.Conn, error)

func (dial dialFunc) transport(l Limits) *http.Transport {
	return &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dial(ctx)
	}, MaxConnsPerHost: l.Connections, MaxIdleConnsPerHost: l.Idle, IdleConnTimeout: l.PoolIdle}
}

const (
	// Gate facts carry the inspected body (up to 8 MiB of JSON), grown by escaping.
	maxMessage = 64 << 20
	maxHeader  = 16 << 10
	// A declared length is allocated only this far before its bytes arrive.
	maxPreallocated = 1 << 20
)

const readyPath = "/_monitor/ready"

type bootstrap struct {
	Data    json.RawMessage         `json:"data"`
	Secrets map[string]secretHandle `json:"secrets,omitempty"`
	HostKey []byte                  `json:"host_key,omitempty"`
}

type secretHandle struct {
	Configured  bool   `json:"configured"`
	OAuth       bool   `json:"oauth,omitempty"`
	Placeholder string `json:"placeholder"`
}

const (
	streamHeader    = "X-Monitor-Session"
	upgradeProtocol = "monitor-connector"
)

var brokerNetworks = []string{"tcp", "tcp4", "tcp6", "udp", "udp4", "udp6"}

type streamInfo struct {
	ID     string           `json:"id"`
	Name   string           `json:"name"`
	Target connector.Target `json:"target"`
}

// A declared length is allocated at once as far as the caller has paid for it, or maxPreallocated.
func readBody(r io.Reader, size, paid int64) ([]byte, error) {
	if size > maxMessage {
		return nil, errors.New("host message exceeds size limit")
	}
	if size >= 0 && size <= max(paid, maxPreallocated) {
		raw := make([]byte, size)
		_, err := io.ReadFull(r, raw)
		return raw, err
	}
	if size >= 0 {
		var raw bytes.Buffer
		raw.Grow(int(min(size, maxPreallocated)))
		_, err := io.CopyN(&raw, r, size)
		return raw.Bytes(), err
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxMessage+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxMessage {
		return nil, errors.New("host message exceeds size limit")
	}
	return raw, nil
}

func readJSON(r io.Reader, value any) error {
	raw, err := readBody(r, -1, 0)
	if err != nil {
		return err
	}
	return facts.DecodeNumbers(raw, value)
}

func readRequest(w http.ResponseWriter, r *http.Request, timeout time.Duration, paid int64) ([]byte, error) {
	control := http.NewResponseController(w)
	if err := control.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	raw, err := readBody(r.Body, r.ContentLength, paid)
	if err == nil {
		err = control.SetReadDeadline(time.Time{})
	}
	return raw, err
}

func call(ctx context.Context, transport http.RoundTripper, path string, input, output any) error {
	raw, err := json.Marshal(input)
	if err != nil {
		return err
	}
	resp, err := post(ctx, transport, path, raw)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if output == nil {
		_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, maxMessage))
		return err
	}
	return readJSON(resp.Body, output)
}

// The response of an allowed call stays open until ctx ends, unless the caller closes it.
func post(ctx context.Context, transport http.RoundTripper, path string, body []byte) (*http.Response, error) {
	if len(body) > maxMessage {
		return nil, errors.New("host message exceeds size limit")
	}
	r, err := http.NewRequestWithContext(ctx, "POST", "http://connector"+path, &sendOnce{body: body})
	if err != nil {
		return nil, err
	}
	r.ContentLength = int64(len(body))
	resp, err := transport.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		return nil, errors.New(string(raw))
	}
	return resp, nil
}

// sendOnce lets go of its bytes once sent, since a gate's request stays open while its operation runs.
type sendOnce struct {
	mu   sync.Mutex
	body []byte
}

func (s *sendOnce) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := copy(p, s.body)
	if s.body = s.body[n:]; len(s.body) == 0 {
		s.body = nil
		return n, io.EOF
	}
	return n, nil
}

func (s *sendOnce) Close() error {
	s.mu.Lock()
	s.body = nil
	s.mu.Unlock()
	return nil
}

func reply(w http.ResponseWriter, value any, err error) {
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(value)
}

type certificate struct {
	Chain [][]byte
	Key   []byte
}
type signing struct {
	Data      []byte
	Algorithm string
}

func connect(ctx context.Context, dial dialFunc, r *http.Request, status int, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := r.Write(conn); err != nil {
		conn.Close()
		return nil, err
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, r)
	if err != nil || resp.StatusCode != status || status == http.StatusSwitchingProtocols && resp.Header.Get("Upgrade") != upgradeProtocol {
		conn.Close()
		return nil, errors.New("connector connection refused")
	}
	if ctx.Err() != nil {
		conn.Close()
		return nil, ctx.Err()
	}
	return netx.Buffered(conn, reader), nil
}

func accept(w http.ResponseWriter, r *http.Request) (net.Conn, error) {
	if r.Header.Get("Upgrade") != upgradeProtocol {
		return nil, errors.New("connector upgrade required")
	}
	return netx.Hijack(w, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+upgradeProtocol+"\r\n\r\n")
}

func serveRPC(ctx context.Context, ln net.Listener, handler http.Handler, l Limits) error {
	return netx.ServeListener(ctx, ln, &http.Server{Handler: handler, ReadHeaderTimeout: l.Read, IdleTimeout: l.ServeIdle, MaxHeaderBytes: maxHeader})
}
