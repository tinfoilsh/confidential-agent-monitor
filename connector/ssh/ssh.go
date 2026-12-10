package ssh

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"golang.org/x/crypto/ssh"
	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

const (
	channelSession = "session"
	sshPort        = 22
	requestExec    = "exec"
)

var refusedRequests = []string{"auth-agent-req@openssh.com", "x11-req"}

// A channel's program stays tracked under the request that started it; other requests end once decided.
var programRequests = []string{"shell", requestExec, "subsystem"}

type SSH struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	HostKey string `json:"host_key"`
	// Jump is a server logged in to first, with the same key, to reach Host from; one with no host is none.
	Jump *SSH `json:"jump,omitempty"`
}

func ParseSSH(config json.RawMessage) (*SSH, error) {
	t := new(SSH)
	return t, facts.DecodeNumbers(config, t)
}

func (t *SSH) Hosts() []string {
	if jump := t.via(); jump != nil {
		return jump.Hosts()
	}
	return []string{t.Host}
}

func (t *SSH) via() *SSH {
	if t.Jump == nil || t.Jump.Host == "" {
		return nil
	}
	return t.Jump
}

type stream struct {
	ctx    context.Context
	cancel context.CancelFunc
	conn   net.Conn
	gate   connector.Gate
}

func newStream(ctx context.Context, conn net.Conn, gate connector.Gate) *stream {
	ctx, cancel := context.WithCancel(ctx)
	return &stream{ctx, cancel, conn, gate}
}

func (s *stream) close() { s.cancel(); s.conn.Close() }

type upstream struct {
	dial    func(context.Context, string, string) (net.Conn, error)
	key     func(context.Context) (string, error)
	clients *clients
}

// Channels of every stream share upstream clients, each holding at most OpenSSH's default MaxSessions.
const clientSessions = 10

type clients struct {
	mu   sync.Mutex
	open map[*ssh.Client]int
	// One dial at a time, so that a burst of channels fills a client before dialing another.
	dialing chan struct{}
}

func newUpstream(dial func(context.Context, string, string) (net.Conn, error), key func(context.Context) (string, error)) upstream {
	return upstream{dial, key, &clients{open: map[*ssh.Client]int{}, dialing: make(chan struct{}, 1)}}
}

func (p *clients) reuse() *ssh.Client {
	p.mu.Lock()
	defer p.mu.Unlock()
	for c, n := range p.open {
		if n < clientSessions {
			p.open[c]++
			return c
		}
	}
	return nil
}

func (t *SSH) acquire(ctx context.Context, u upstream) (*ssh.Client, error) {
	p := u.clients
	if c := p.reuse(); c != nil {
		return c, nil
	}
	select {
	case p.dialing <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-p.dialing }()
	if c := p.reuse(); c != nil {
		return c, nil
	}
	c, err := t.dial(ctx, u)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.open[c] = 1
	p.mu.Unlock()
	go func() {
		c.Wait()
		p.mu.Lock()
		delete(p.open, c)
		p.mu.Unlock()
	}()
	return c, nil
}

func (p *clients) release(c *ssh.Client) {
	p.mu.Lock()
	n, ok := p.open[c]
	if ok && n > 1 {
		p.open[c] = n - 1
	} else {
		delete(p.open, c)
	}
	p.mu.Unlock()
	if n == 1 {
		c.Close()
	}
}

func (t *SSH) dial(ctx context.Context, u upstream) (up *ssh.Client, err error) {
	if jump := t.via(); jump != nil {
		client, err := jump.dial(ctx, u)
		if err != nil {
			return nil, fmt.Errorf("jump host %s: %w", jump.Host, err)
		}
		defer func() {
			if up == nil {
				client.Close()
				return
			}
			go func() { up.Wait(); client.Close() }()
		}()
		u.dial = client.DialContext
	}
	hostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(t.HostKey))
	if err != nil {
		return nil, fmt.Errorf("host_key: %w", err)
	}
	secret, err := u.key(ctx)
	if err != nil {
		return nil, err
	}
	signer, err := parsePrivateKey([]byte(secret))
	if err != nil {
		return nil, err
	}
	hostKeyAlgorithms := []string{hostKey.Type()}
	if hostKey.Type() == ssh.KeyAlgoRSA {
		hostKeyAlgorithms = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	addr := net.JoinHostPort(t.Host, strconv.Itoa(cmp.Or(t.Port, sshPort)))
	conn, err := u.dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	// The client outlives the stream that dials it, so ctx bounds only the handshake.
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{
		User:              t.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback:   ssh.FixedHostKey(hostKey),
		HostKeyAlgorithms: hostKeyAlgorithms,
	})
	if err != nil {
		return nil, err
	}
	return ssh.NewClient(c, chans, reqs), nil
}

func (t *SSH) Handler(dial func(ctx context.Context, network, address string) (net.Conn, error), host ssh.Signer, key func(context.Context) (string, error)) connector.Serve {
	u := newUpstream(dial, key)
	return func(ctx context.Context, conn net.Conn, _ string, _ connector.Target, gate connector.Gate) {
		s := newStream(ctx, conn, gate)
		t.serve(s, host, u, func(up *ssh.Client, nc ssh.NewChannel) {
			op, done := context.WithCancel(s.ctx)
			defer done()
			relayChannel(up, nc, func(r *ssh.Request) (func(bool), error) {
				event := facts.Capture(eventForSSH(r).Describe(t.Host), nil)
				request, end := context.WithCancel(op)
				if slices.Contains(programRequests, r.Type) {
					// A program the server started runs until the channel closes.
					return func(started bool) {
						if !started {
							end()
						}
					}, s.gate(request, event)
				}
				return func(bool) { end() }, s.gate(request, event)
			})
		})
	}
}

func (t *SSH) serve(s *stream, host ssh.Signer, u upstream, pump func(*ssh.Client, ssh.NewChannel)) {
	serveSessions(s, host, func(nc ssh.NewChannel) {
		up, err := t.acquire(s.ctx, u)
		if err != nil {
			log.Printf("%s: %v", t.Host, err)
			nc.Reject(ssh.ConnectionFailed, "upstream unavailable")
			return
		}
		defer u.clients.release(up)
		pump(up, nc)
	})
}

func serveSessions(s *stream, host ssh.Signer, serve func(ssh.NewChannel)) {
	defer s.cancel()
	chans, err := innerSSH(s.conn, host)
	if err != nil {
		return
	}
	var workers sync.WaitGroup
	defer func() { s.close(); workers.Wait() }()
	for nc := range chans {
		if nc.ChannelType() != channelSession {
			nc.Reject(ssh.Prohibited, "only session channels are supported")
			continue
		}
		workers.Go(func() { serve(nc) })
	}
}

// check decides a request, and returns what ends its decision once the server has answered it.
func relayChannel(up *ssh.Client, nc ssh.NewChannel, check func(*ssh.Request) (func(bool), error)) {
	upCh, upReqs, err := up.OpenChannel(channelSession, nc.ExtraData())
	if err != nil {
		nc.Reject(ssh.ConnectionFailed, err.Error())
		return
	}

	ch, reqs, err := nc.Accept()
	if err != nil {
		upCh.Close()
		return
	}
	var workers sync.WaitGroup
	defer workers.Wait()
	defer upCh.Close()
	defer ch.Close()
	workers.Go(func() {
		if _, err := io.Copy(upCh, ch); err == nil {
			upCh.CloseWrite()
		}
	})
	var answering sync.Mutex
	workers.Go(func() {
		forwardRequests(upCh, reqs, check, &answering)
		upCh.Close()
	})
	var replies, output sync.WaitGroup
	replies.Go(func() { forwardRequests(ch, upReqs, nil, new(sync.Mutex)) })
	output.Go(func() { io.Copy(ch, upCh) })
	io.Copy(ch.Stderr(), upCh.Stderr())
	output.Wait()
	ch.CloseWrite()
	replies.Wait()
	// A command can end before the reply that started it is passed on, which closing first would drop.
	answering.Lock()
	ch.Close()
	answering.Unlock()
}

func forwardRequests(dst ssh.Channel, reqs <-chan *ssh.Request, check func(*ssh.Request) (func(bool), error), busy *sync.Mutex) {
	for r := range reqs {
		allowed, done := !slices.Contains(refusedRequests, r.Type), func(bool) {}
		if allowed && check != nil {
			var err error
			done, err = check(r)
			allowed = err == nil
		}
		busy.Lock()
		ok := false
		if allowed {
			// A checked request always asks for the server's answer, so its decision lasts until the server has handled it.
			ok, _ = dst.SendRequest(r.Type, r.WantReply || check != nil, r.Payload)
		}
		if r.WantReply {
			r.Reply(ok, nil)
		}
		busy.Unlock()
		done(ok)
	}
}

func eventForSSH(r *ssh.Request) *SSHRequest {
	layer := &SSHFacts{Request: r.Type}
	e := &SSHRequest{SSH: layer}
	switch r.Type {
	case requestExec:
		var p struct{ Command string }
		if ssh.Unmarshal(r.Payload, &p) == nil {
			layer.Command = p.Command
			if args := argv(p.Command); args != nil {
				e.Command = &CommandFacts{Argv: args}
			}
		}
	case "subsystem":
		var p struct{ Name string }
		if ssh.Unmarshal(r.Payload, &p) == nil {
			layer.Subsystem = p.Name
		}
	case "env":
		var p SSHEnvFacts
		if ssh.Unmarshal(r.Payload, &p) == nil {
			layer.Env = &p
		}
	case "pty-req":
		var p struct {
			Term string
			Rest []byte `ssh:"rest"`
		}
		if ssh.Unmarshal(r.Payload, &p) == nil {
			layer.Term = p.Term
		}
	}
	return e
}

func argv(command string) []string {
	file, err := syntax.NewParser().Parse(strings.NewReader(command), "")
	if err != nil || len(file.Stmts) != 1 {
		return nil
	}
	stmt := file.Stmts[0]
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || stmt.Negated || stmt.Background || len(stmt.Redirs) > 0 || len(call.Assigns) > 0 {
		return nil
	}
	for _, word := range call.Args {
		if !literal(word.Parts) || expands(word) {
			return nil
		}
	}
	args, err := expand.Fields(&expand.Config{}, call.Args...)
	// Brace expansion splits a word, which dash does not.
	if err != nil || len(args) != len(call.Args) {
		return nil
	}
	return args
}

// The remote shell expands unquoted globs and tildes against its own files and home, and zsh a leading = to a command's path.
func expands(word *syntax.Word) bool {
	for i, part := range word.Parts {
		if lit, ok := part.(*syntax.Lit); ok && (strings.ContainsAny(lit.Value, "*?[") || strings.Contains(lit.Value, "=~") || strings.Contains(lit.Value, ":~") || i == 0 && strings.IndexAny(lit.Value, "~=") == 0) {
			return true
		}
	}
	return false
}

func literal(parts []syntax.WordPart) bool {
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit, *syntax.SglQuoted:
		case *syntax.DblQuoted:
			if !literal(p.Parts) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func innerSSH(s net.Conn, host ssh.Signer) (<-chan ssh.NewChannel, error) {
	config := &ssh.ServerConfig{NoClientAuth: true}
	if host != nil {
		config.AddHostKey(host)
	}
	_, chans, reqs, err := ssh.NewServerConn(s, config)
	if err != nil {
		return nil, err
	}
	go ssh.DiscardRequests(reqs)
	return chans, nil
}

type SSHRequest Details

func (r *SSHRequest) Describe(host string) facts.Observation {
	v := r.SSH
	action := map[string]string{"pty-req": "session", "env": "session", "window-change": "session", "signal": "session", "break": "session", "exec": "run", "shell": "shell"}[v.Request]
	if v.Request == "subsystem" && v.Subsystem == "sftp" {
		action = "files"
	}
	scope := map[string]any{}
	if v.Command != "" {
		scope["command"] = v.Command
	}
	title := map[string]string{"run": "Run " + v.Command + " on " + host, "shell": "Open a shell on " + host, "files": "Transfer files on " + host}[action]
	if title == "" {
		title = "SSH " + v.Request
	}
	op := &facts.Operation{Action: action}
	return facts.Observation{Operation: op, Title: title, Parameters: scope, Details: Details(*r)}
}
