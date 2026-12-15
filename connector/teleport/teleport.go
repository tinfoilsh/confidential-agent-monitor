package teleport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"github.com/tinfoilsh/confidential-agent-monitor/core/transport/netx"
)

const (
	defaultPort      = "443"
	helloTimeout     = 30 * time.Second
	idleTimeout      = time.Minute
	maxDiscoverBytes = 1 << 20
	alpnGRPC         = "teleport-proxy-grpc"
	alpnH2           = "h2"
	alpnHTTP1        = "http/1.1"
)

const (
	KindJoin     = "join"
	KindDiscover = "discover"
	KindTunnel   = "tunnel"
)

var (
	hostname        = regexp.MustCompile(`\A[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\z`)
	discoverPaths   = []string{"/webapi/find", "/webapi/ping"}
	tunnelProtocols = []string{"teleport-reversetunnelv2", "teleport-reversetunnel"}
	errPeeked       = errors.New("client hello read")
)

type Teleport struct {
	Proxy string `json:"proxy"`
	host  string
	port  uint32
}

func Parse(config json.RawMessage) (*Teleport, error) {
	t := new(Teleport)
	if err := facts.DecodeNumbers(config, t); err != nil {
		return nil, err
	}
	host, port := t.Proxy, defaultPort
	if strings.Contains(t.Proxy, ":") {
		var err error
		if host, port, err = net.SplitHostPort(t.Proxy); err != nil {
			return nil, fmt.Errorf("invalid Teleport proxy %q; use host[:port]", t.Proxy)
		}
	}
	if net.ParseIP(host) != nil {
		return nil, fmt.Errorf("Teleport proxy %q must be a hostname; a client sends no server name for an IP address", t.Proxy)
	}
	host = strings.ToLower(host)
	number, err := strconv.ParseUint(port, 10, 16)
	if !hostname.MatchString(host) || err != nil || number == 0 {
		return nil, fmt.Errorf("invalid Teleport proxy %q; use host[:port]", t.Proxy)
	}
	t.host, t.port = host, uint32(number)
	return t, nil
}

func (t *Teleport) Host() string { return t.host }

func (t *Teleport) Address() string {
	return net.JoinHostPort(t.host, strconv.FormatUint(uint64(t.port), 10))
}

func (t *Teleport) Claim(target connector.Target) int {
	if target.Network != "" && target.Network != "tcp" || target.Port != t.port || !strings.EqualFold(target.Host, t.host) {
		return -1
	}
	return len(t.host)
}

func (f *TeleportFacts) Describe() facts.Observation {
	o := facts.Observation{Operation: &facts.Operation{Action: f.Kind}, Details: Details{Teleport: f}}
	switch f.Kind {
	case KindJoin:
		o.Title = "Join a Teleport node to " + f.Proxy
		o.Parameters = map[string]any{}
		if f.Node != "" {
			o.Title = "Join Teleport node " + f.Node + " to " + f.Proxy
			o.Parameters["node"] = f.Node
		}
	case KindDiscover:
		o.Title = "Read " + f.Path + " from " + f.Proxy
	case KindTunnel:
		o.Title = "Open a Teleport reverse tunnel to " + f.Proxy
	}
	return o
}

type Host struct {
	Dial        netx.DialContext
	TLS         func(ctx context.Context, host string) *tls.Config
	Token       func(ctx context.Context) (string, error)
	Placeholder string
	Drain       time.Duration
}

func (t *Teleport) Handler(h Host) connector.Serve {
	return func(ctx context.Context, conn net.Conn, _ string, target connector.Target, gate connector.Gate) {
		if t.Claim(target) < 0 {
			return
		}
		hello, conn, err := peek(conn)
		if err != nil || !strings.EqualFold(hello.ServerName, t.host) {
			return
		}
		switch classify(hello.SupportedProtos) {
		case KindTunnel:
			t.tunnel(ctx, conn, h, hello.SupportedProtos, gate)
		case KindDiscover:
			t.discover(ctx, conn, h, gate)
		case KindJoin:
			t.join(ctx, conn, h, gate)
		}
	}
}

func classify(protos []string) string {
	set := map[string]bool{}
	for _, p := range protos {
		if set[p] {
			return ""
		}
		set[p] = true
	}
	only := func(allowed ...string) bool {
		return !slices.ContainsFunc(protos, func(p string) bool { return !slices.Contains(allowed, p) })
	}
	switch {
	case len(protos) == 0 || only(alpnH2, alpnHTTP1):
		return KindDiscover
	case len(protos) == 2 && set[alpnGRPC] && set[alpnH2]:
		return KindJoin
	case only(tunnelProtocols...):
		return KindTunnel
	}
	return ""
}

type recorder struct {
	net.Conn
	read bytes.Buffer
}

func (r *recorder) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	r.read.Write(p[:n])
	return n, err
}

// The peek must not answer the client: the stream may still be relayed byte for byte.
func (r *recorder) Write([]byte) (int, error) { return 0, net.ErrClosed }

func peek(conn net.Conn) (*tls.ClientHelloInfo, net.Conn, error) {
	r := &recorder{Conn: conn}
	var hello *tls.ClientHelloInfo
	timer := time.AfterFunc(helloTimeout, func() { conn.Close() })
	tls.Server(r, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		hello = h
		return nil, errPeeked
	}}).Handshake()
	if !timer.Stop() || hello == nil {
		return nil, nil, errors.New("no TLS ClientHello")
	}
	read := r.read.Bytes()
	replay := bufio.NewReaderSize(bytes.NewReader(read), len(read))
	if _, err := replay.Peek(len(read)); err != nil {
		return nil, nil, err
	}
	return hello, netx.Buffered(conn, replay), nil
}

func capture(f *TeleportFacts) facts.Event { return facts.Capture(f.Describe(), nil) }

func (t *Teleport) tunnel(ctx context.Context, conn net.Conn, h Host, alpn []string, gate connector.Gate) {
	if gate(ctx, capture(&TeleportFacts{Kind: KindTunnel, Proxy: t.Address(), ALPN: alpn})) != nil {
		return
	}
	upstream, err := h.Dial(ctx, "tcp", t.Address())
	if err != nil {
		return
	}
	netx.Relay(ctx, conn, upstream, h.Drain)
}

func (t *Teleport) terminate(ctx context.Context, conn net.Conn, h Host, protos ...string) (*tls.Conn, bool) {
	config := h.TLS(ctx, t.host)
	config.NextProtos = protos
	server := tls.Server(conn, config)
	if server.HandshakeContext(ctx) != nil {
		return nil, false
	}
	negotiated := server.ConnectionState().NegotiatedProtocol
	return server, negotiated == "" && slices.Contains(protos, alpnHTTP1) || slices.Contains(protos, negotiated)
}

func (t *Teleport) serve(ctx context.Context, conn *tls.Conn, protocols http.Protocols, handler func(w http.ResponseWriter, r *http.Request, refuse func())) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	refuse := func() {
		cancel()
		conn.Close()
		panic(http.ErrAbortHandler)
	}
	netx.ServeConn(ctx, conn, &http.Server{
		Protocols:         &protocols,
		HTTP2:             &http.HTTP2Config{MaxConcurrentStreams: 1},
		ReadHeaderTimeout: helloTimeout,
		IdleTimeout:       idleTimeout,
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler(w, r, refuse) }),
	})
}

func (t *Teleport) discover(ctx context.Context, conn net.Conn, h Host, gate connector.Gate) {
	server, ok := t.terminate(ctx, conn, h, alpnH2, alpnHTTP1)
	if !ok {
		return
	}
	transport := netx.Transport(h.Dial)
	defer transport.CloseIdleConnections()
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	t.serve(ctx, server, protocols, func(w http.ResponseWriter, r *http.Request, refuse func()) {
		if r.Method != http.MethodGet || !slices.Contains(discoverPaths, r.URL.Path) || r.URL.RawQuery != "" || r.ContentLength != 0 ||
			gate(r.Context(), capture(&TeleportFacts{Kind: KindDiscover, Proxy: t.Address(), Path: r.URL.Path})) != nil {
			refuse()
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "https://"+t.Address()+r.URL.Path, nil)
		if err != nil {
			refuse()
		}
		resp, err := transport.RoundTrip(req)
		if err != nil {
			refuse()
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxDiscoverBytes+1))
		if err != nil || len(body) > maxDiscoverBytes {
			refuse()
		}
		for name, values := range resp.Header {
			if !slices.Contains(hopHeaders, http.CanonicalHeaderKey(name)) {
				w.Header()[name] = values
			}
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(resp.StatusCode)
		w.Write(body)
	})
}

var hopHeaders = []string{"Connection", "Keep-Alive", "Proxy-Connection", "Transfer-Encoding", "Upgrade", "Te", "Trailer", "Content-Length"}
