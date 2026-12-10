package sshtransport

import (
	"context"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"sync"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/core/transport/netx"
	"golang.org/x/crypto/ssh"
)

const (
	keepalive        = "keepalive@openssh.com"
	forwardRequest   = "tcpip-forward"
	cancelRequest    = "cancel-tcpip-forward"
	directChannel    = "direct-tcpip"
	forwardedChannel = "forwarded-tcpip"
)

var ErrUnavailable = errors.New("unavailable")

type Handler = func(*ssh.ServerConn, <-chan ssh.NewChannel, <-chan *ssh.Request)

type HandlerForKey = func(conn ssh.ConnMetadata, key ssh.PublicKey) (Handler, error)

type Limits struct {
	MaxAuthTries, MaxHandshakes int
	HandshakeTimeout            time.Duration
}

type handlerKey struct{}

func Serve(ln net.Listener, hostKey func() ssh.Signer, limits Limits, handlerForKey HandlerForKey, failed func(error)) {
	handshakes := make(chan struct{}, limits.MaxHandshakes)
	for {
		nc, err := ln.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				failed(err)
			}
			return
		}
		host := hostKey()
		if host == nil {
			nc.Close()
			continue
		}
		select {
		case handshakes <- struct{}{}:
		default:
			nc.Close()
			continue
		}
		config := &ssh.ServerConfig{
			MaxAuthTries: limits.MaxAuthTries,
			PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
				handler, err := handlerForKey(conn, key)
				if err != nil {
					return nil, err
				}
				if handler == nil {
					return nil, errors.New("key refused")
				}
				return &ssh.Permissions{ExtraData: map[any]any{handlerKey{}: handler}}, nil
			},
		}
		config.AddHostKey(host)
		go func() {
			nc.SetDeadline(time.Now().Add(limits.HandshakeTimeout))
			conn, chans, reqs, err := ssh.NewServerConn(nc, config)
			<-handshakes
			if err != nil {
				nc.Close()
				return
			}
			nc.SetDeadline(time.Time{})
			defer conn.Close()
			conn.Permissions.ExtraData[handlerKey{}].(Handler)(conn, chans, reqs)
		}()
	}
}

func ServeDirect(chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request, open netx.Open) {
	go AnswerKeepalives(reqs)
	connected, disconnect := context.WithCancel(context.Background())
	defer disconnect()
	for nc := range chans {
		var t TCPIP
		if nc.ChannelType() != directChannel {
			nc.Reject(ssh.Prohibited, "only direct-tcpip channels are forwarded")
			continue
		}
		if err := ssh.Unmarshal(nc.ExtraData(), &t); err != nil {
			nc.Reject(ssh.Prohibited, "malformed direct-tcpip request")
			continue
		}
		go func() {
			ctx, cancel := context.WithCancel(connected)
			defer cancel()
			accepted := false
			err := open(ctx, "tcp", t.Host, t.Port, func() (net.Conn, error) {
				accepted = true
				ch, reqs, err := nc.Accept()
				if err != nil {
					return nil, err
				}
				conn := NewConn(ch, reqs)
				go func() {
					<-conn.Done()
					cancel()
				}()
				return conn, nil
			})
			if err == nil || accepted {
				return
			}
			reason := ssh.Prohibited
			if errors.Is(err, ErrUnavailable) {
				reason = ssh.ConnectionFailed
			}
			nc.Reject(reason, err.Error())
		}()
	}
}

func AnswerKeepalives(requests <-chan *ssh.Request) {
	for req := range requests {
		req.Reply(req.Type == keepalive, nil)
	}
}

type TCPIP struct {
	Host       string
	Port       uint32
	OriginHost string
	OriginPort uint32
}

type Conn struct {
	ssh.Channel
	reader *reader
	closed <-chan struct{}
}

// A read deadline needs a pipe and a goroutine copying into it, so reads go to the channel until one is set.
type reader struct {
	mu      sync.Mutex
	pipe    net.Conn
	readers int
}

func NewConn(ch ssh.Channel, requests <-chan *ssh.Request) Conn {
	closed := make(chan struct{})
	go func() { ssh.DiscardRequests(requests); close(closed) }()
	return Conn{Channel: ch, reader: new(reader), closed: closed}
}

func (c Conn) Done() <-chan struct{} { return c.closed }

func (c Conn) Read(p []byte) (int, error) {
	c.reader.mu.Lock()
	pipe := c.reader.pipe
	if pipe == nil {
		c.reader.readers++
	}
	c.reader.mu.Unlock()
	if pipe != nil {
		return pipe.Read(p)
	}
	n, err := c.Channel.Read(p)
	c.reader.mu.Lock()
	c.reader.readers--
	c.reader.mu.Unlock()
	return n, err
}

func (c Conn) Close() error {
	c.reader.mu.Lock()
	if c.reader.pipe != nil {
		c.reader.pipe.Close()
	}
	c.reader.mu.Unlock()
	return c.Channel.Close()
}

func (Conn) LocalAddr() net.Addr             { return &net.TCPAddr{} }
func (Conn) RemoteAddr() net.Addr            { return &net.TCPAddr{} }
func (c Conn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }
func (c Conn) SetReadDeadline(t time.Time) error {
	c.reader.mu.Lock()
	defer c.reader.mu.Unlock()
	if c.reader.pipe == nil {
		if c.reader.readers > 0 {
			return os.ErrNoDeadline
		}
		r, w := net.Pipe()
		go func() { defer w.Close(); io.Copy(w, c.Channel) }()
		c.reader.pipe = r
	}
	return c.reader.pipe.SetReadDeadline(t)
}
func (Conn) SetWriteDeadline(time.Time) error { return nil }

type Forwards struct {
	conn        *ssh.ServerConn
	limit       int
	openTimeout time.Duration
	mu          sync.Mutex
	addresses   map[address]bool
}

type address struct {
	Host string
	Port uint32
}

func NewForwards(conn *ssh.ServerConn, limit int, openTimeout time.Duration) *Forwards {
	return &Forwards{conn: conn, limit: limit, openTimeout: openTimeout, addresses: map[address]bool{}}
}

func (f *Forwards) Serve(requests <-chan *ssh.Request) {
	for req := range requests {
		ok := req.Type == keepalive
		var a address
		if (req.Type == forwardRequest || req.Type == cancelRequest) && ssh.Unmarshal(req.Payload, &a) == nil && a.Port > 0 && a.Port <= math.MaxUint16 {
			f.mu.Lock()
			if req.Type == cancelRequest {
				ok = f.addresses[a]
				delete(f.addresses, a)
			} else if !f.addresses[a] && len(f.addresses) < f.limit {
				f.addresses[a], ok = true, true
			}
			f.mu.Unlock()
		}
		req.Reply(ok, nil)
	}
}

func (f *Forwards) Has(host string, port uint32) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.addresses[address{host, port}]
}

func (f *Forwards) Dial(host string, port uint32) (net.Conn, error) {
	if !f.Has(host, port) {
		return nil, errors.New("address is not forwarded")
	}
	stalled := time.AfterFunc(f.openTimeout, func() { f.conn.Close() })
	defer stalled.Stop()
	channel, requests, err := f.conn.OpenChannel(forwardedChannel, ssh.Marshal(TCPIP{host, port, host, port}))
	if err != nil {
		return nil, err
	}
	return NewConn(channel, requests), nil
}
