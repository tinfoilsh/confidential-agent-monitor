package tcp

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"github.com/tinfoilsh/confidential-agent-monitor/core/transport/netx"
)

const maxPort = 65535

// RFC 4253 section 4.2: an SSH client's first bytes are its identification string, which starts with these.
const sshIdent = "SSH-"

type TCP struct {
	Hosts []string `json:"hosts"`
	Ports []uint32 `json:"ports,omitempty"`
	// RefuseSSH closes a stream whose client opens with an SSH identification string, so SSH goes through an SSH connection.
	RefuseSSH bool `json:"refuse_ssh,omitempty"`
}

func Parse(config json.RawMessage) (*TCP, error) {
	c := new(TCP)
	if err := facts.DecodeNumbers(config, c); err != nil {
		return nil, err
	}
	if len(c.Hosts) == 0 {
		return nil, errors.New("TCP needs at least one host pattern")
	}
	for _, host := range c.Hosts {
		if _, err := path.Match(host, "example.com"); err != nil || host == "" || strings.ContainsAny(host, "/\\ \t\r\n") {
			return nil, fmt.Errorf("invalid TCP host pattern %q", host)
		}
	}
	for _, port := range c.Ports {
		if port == 0 || port > maxPort {
			return nil, fmt.Errorf("invalid TCP port %d; use 1 to %d", port, maxPort)
		}
	}
	return c, nil
}

func (c *TCP) Claim(target connector.Target) int {
	if target.Port == 0 || target.Port > maxPort || target.Host == "" {
		return -1
	}
	if len(c.Ports) > 0 && !slices.Contains(c.Ports, target.Port) {
		return -1
	}
	score := -1
	for _, pattern := range c.Hosts {
		if ok, _ := path.Match(strings.ToLower(pattern), strings.ToLower(target.Host)); ok {
			if pattern == "*" {
				score = max(score, 0)
			} else {
				score = max(score, len(pattern))
			}
		}
	}
	return score
}

func (r *TCPFacts) Describe() facts.Observation {
	return facts.Observation{Title: "Connect to " + net.JoinHostPort(r.Host, strconv.Itoa(int(r.Port))),
		Operation:  &facts.Operation{Action: "connect"},
		Parameters: map[string]any{"host": r.Host, "port": r.Port}, Details: Details{TCP: r}}
}

func (c *TCP) Handler(dial func(ctx context.Context, network, address string) (net.Conn, error), drain time.Duration) connector.Serve {
	return func(ctx context.Context, conn net.Conn, _ string, target connector.Target, gate connector.Gate) {
		if c.Claim(target) < 0 || gate(ctx, facts.Capture((&TCPFacts{Host: target.Host, Port: target.Port}).Describe(), nil)) != nil {
			return
		}
		upstream, err := dial(ctx, "tcp", net.JoinHostPort(target.Host, strconv.Itoa(int(target.Port))))
		if err != nil {
			return
		}
		if c.RefuseSSH {
			conn = &sshGuard{Conn: conn, refuse: func() error {
				return gate(ctx, facts.Capture((&TCPFacts{Host: target.Host, Port: target.Port}).describeSSH(), errors.New("this connection refuses raw SSH; reach the server through an SSH connection")))
			}}
		}
		netx.Relay(ctx, conn, upstream, drain)
	}
}

func (r *TCPFacts) describeSSH() facts.Observation {
	o := r.Describe()
	o.Title = "SSH to " + net.JoinHostPort(r.Host, strconv.Itoa(int(r.Port))) + " outside an SSH connection"
	return o
}

// sshGuard holds the client's first bytes for as long as they could begin an SSH identification string, and fails the read once they do.
// Only reads from the client wait on it, so a server that speaks first is relayed at once.
type sshGuard struct {
	net.Conn
	refuse  func() error
	held    [len(sshIdent)]byte
	n, sent int
	decided bool
	err     error
}

func (g *sshGuard) Read(p []byte) (int, error) {
	for !g.decided {
		n, err := g.Conn.Read(g.held[g.n:])
		g.n += n
		switch {
		case string(g.held[:g.n]) == sshIdent:
			g.decided, g.sent = true, g.n
			g.err = cmp.Or(g.refuse(), errors.New("raw SSH refused"))
		case err != nil || !strings.HasPrefix(sshIdent, string(g.held[:g.n])):
			g.decided, g.err = true, err
		}
	}
	if g.sent < g.n {
		n := copy(p, g.held[g.sent:g.n])
		g.sent += n
		return n, nil
	}
	if g.err != nil {
		return 0, g.err
	}
	return g.Conn.Read(p)
}

// Relay looks for these on the connection it is given, so the guard passes them through.
func (g *sshGuard) CloseWrite() error {
	if writer, ok := g.Conn.(interface{ CloseWrite() error }); ok {
		return writer.CloseWrite()
	}
	return errors.ErrUnsupported
}

func (g *sshGuard) Done() <-chan struct{} {
	if channel, ok := g.Conn.(interface{ Done() <-chan struct{} }); ok {
		return channel.Done()
	}
	return nil
}
