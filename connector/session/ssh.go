package session

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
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

var errUnlisted = errors.New("a connection to several servers relays only commands, shells, terminals and file transfer")

type SSH struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	HostKey string `json:"host_key"`
	// Config is an OpenSSH client configuration naming several servers, whose host keys KnownHosts lists.
	Config     string `json:"config"`
	KnownHosts string `json:"known_hosts"`
	servers    []*Server
	// names maps each name of a server to it, built once when the config is parsed.
	names map[string]*Server
}

func ParseSSH(config json.RawMessage) (*SSH, error) {
	t := new(SSH)
	if err := facts.DecodeNumbers(config, t); err != nil {
		return nil, err
	}
	if t.Config == "" && t.KnownHosts == "" {
		return t, nil
	}
	if t.Host != "" || t.Port != 0 || t.User != "" || t.HostKey != "" {
		return nil, errors.New("an SSH connection takes one host or an ssh config, not both")
	}
	var err error
	if t.servers, err = ParseServers(t.Config, t.KnownHosts); err != nil {
		return nil, err
	}
	t.names = serverNames(t.servers)
	return t, nil
}

// Hosts are the addresses the Perimeter dials itself; a server behind a jump host is dialed from that host.
func (t *SSH) Hosts() []string {
	if len(t.servers) == 0 {
		return []string{t.Host}
	}
	var hosts []string
	for _, s := range t.servers {
		if len(s.Jump) == 0 && !slices.Contains(hosts, s.Host) {
			hosts = append(hosts, s.Host)
		}
	}
	return hosts
}

// Multiple reports whether the connection lists its servers in an ssh config.
func (t *SSH) Multiple() bool { return len(t.servers) != 0 }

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
	dial func(context.Context, string, string) (net.Conn, error)
	key  func(context.Context) (string, error)
}

// The one server of a connection set up without an ssh config.
func (t *SSH) single() (*Server, error) {
	hostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(t.HostKey))
	if err != nil {
		return nil, fmt.Errorf("host_key: %w", err)
	}
	return &Server{Name: t.Host, Host: t.Host, Port: cmp.Or(t.Port, sshPort), User: t.User, Keys: []ssh.PublicKey{hostKey}}, nil
}

func hostKeyAlgorithms(keys []ssh.PublicKey) []string {
	var algorithms []string
	for _, key := range keys {
		if key.Type() == ssh.KeyAlgoRSA {
			algorithms = append(algorithms, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA)
		} else {
			algorithms = append(algorithms, key.Type())
		}
	}
	return slices.Compact(algorithms)
}

func pinnedHostKey(keys []ssh.PublicKey) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, offered ssh.PublicKey) error {
		for _, key := range keys {
			if bytes.Equal(key.Marshal(), offered.Marshal()) {
				return nil
			}
		}
		return errors.New("ssh: host key mismatch")
	}
}

// dial logs in to server with the stored key, through each of its jump hosts in turn.
func (t *SSH) dial(s *stream, u upstream, server *Server) (*ssh.Client, error) {
	hops := []*Server{server}
	if len(server.Jump) != 0 {
		var err error
		if hops, err = route(t.names, server); err != nil {
			return nil, err
		}
	}
	secret, err := u.key(s.ctx)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey([]byte(secret))
	if err != nil {
		return nil, err
	}
	var client *ssh.Client
	for _, hop := range hops {
		addr := net.JoinHostPort(hop.Host, strconv.Itoa(hop.Port))
		var conn net.Conn
		if client == nil {
			conn, err = u.dial(s.ctx, "tcp", addr)
		} else {
			conn, err = client.DialContext(s.ctx, "tcp", addr)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", hop.Name, err)
		}
		context.AfterFunc(s.ctx, func() { conn.Close() })
		c, chans, reqs, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{
			User:              hop.User,
			Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
			HostKeyCallback:   pinnedHostKey(hop.Keys),
			HostKeyAlgorithms: hostKeyAlgorithms(hop.Keys),
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", hop.Name, err)
		}
		client = ssh.NewClient(c, chans, reqs)
	}
	return client, nil
}

func (t *SSH) Handler(dial func(ctx context.Context, network, address string) (net.Conn, error), host ssh.Signer, key func(context.Context) (string, error)) connector.Serve {
	return func(ctx context.Context, conn net.Conn, _ string, target connector.Target, gate connector.Gate) {
		s := newStream(ctx, conn, gate)
		t.serve(s, host, target, upstream{dial, key}, func(server *Server, up *ssh.Client, nc ssh.NewChannel) {
			relayChannel(up, nc, func(r *ssh.Request) error {
				o, unlisted := t.describe(server, eventForSSH(r))
				return cmp.Or(s.gate(s.ctx, facts.Capture(o, unlisted)), unlisted)
			})
		})
	}
}

// A request with no action of its server would be decided without the server's access, so it is captured as refused.
func (t *SSH) describe(server *Server, r *SSHRequest) (facts.Observation, error) {
	o := r.Describe(server.Name)
	if !t.Multiple() {
		return o, nil
	}
	o.Parameters["host"] = server.Name
	i := slices.IndexFunc(serverActions, func(a serverAction) bool { return a.key == o.Operation.Action })
	if i < 0 {
		return o, errUnlisted
	}
	o.Operation.Action = server.ID + "." + o.Operation.Action
	o.Operation.Effects = serverActions[i].effects
	return o, nil
}

func (t *SSH) serve(s *stream, host ssh.Signer, target connector.Target, u upstream, pump func(*Server, *ssh.Client, ssh.NewChannel)) {
	serveSessions(s, host, func(user string, workers *sync.WaitGroup) func(ssh.NewChannel) {
		server, err := t.single()
		if t.Multiple() {
			if server, err = t.selectServer(target, user); err == nil {
				err = s.gate(s.ctx, facts.Capture(server.connect(), nil))
			}
		}
		if err != nil {
			// The session is accepted before its server is known, so the refusal reaches the client as each channel's.
			return func(nc ssh.NewChannel) { nc.Reject(ssh.ConnectionFailed, err.Error()) }
		}
		up, err := t.dial(s, u, server)
		if err != nil {
			log.Printf("%s: %v", server.Name, err)
			return nil
		}
		workers.Go(func() {
			up.Wait()
			s.close()
		})
		return func(nc ssh.NewChannel) { pump(server, up, nc) }
	})
}

func serveSessions(s *stream, host ssh.Signer, start func(user string, workers *sync.WaitGroup) func(ssh.NewChannel)) {
	defer s.cancel()
	user, chans, err := innerSSH(s.conn, host)
	if err != nil {
		return
	}
	var workers sync.WaitGroup
	defer func() { s.close(); workers.Wait() }()
	serve := start(user, &workers)
	if serve == nil {
		return
	}
	for nc := range chans {
		if nc.ChannelType() != channelSession {
			nc.Reject(ssh.Prohibited, "only session channels are supported")
			continue
		}
		workers.Go(func() { serve(nc) })
	}
}

func relayChannel(up *ssh.Client, nc ssh.NewChannel, check func(*ssh.Request) error) {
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
	// Held while one of the client's requests is forwarded and answered.
	var answering sync.Mutex
	workers.Go(func() {
		forwardRequests(upCh, reqs, check, &answering)
		upCh.Close()
	})
	var replies, output sync.WaitGroup
	replies.Go(func() { forwardRequests(ch, upReqs, nil, nil) })
	output.Go(func() { io.Copy(ch, upCh) })
	io.Copy(ch.Stderr(), upCh.Stderr())
	output.Wait()
	ch.CloseWrite()
	replies.Wait()
	// A command can finish before the reply to the request that started it has
	// been passed on; closing the channel first would leave the client without it.
	answering.Lock()
	ch.Close()
	answering.Unlock()
}

// forwardRequests passes each request to dst and answers it, holding busy, if given, while it does.
func forwardRequests(dst ssh.Channel, reqs <-chan *ssh.Request, check func(*ssh.Request) error, busy *sync.Mutex) {
	forward := func(r *ssh.Request) {
		allowed := !slices.Contains(refusedRequests, r.Type) && (check == nil || check(r) == nil)
		if busy != nil {
			busy.Lock()
			defer busy.Unlock()
		}
		ok := false
		if allowed {
			ok, _ = dst.SendRequest(r.Type, r.WantReply, r.Payload)
		}
		if r.WantReply {
			r.Reply(ok, nil)
		}
	}
	for r := range reqs {
		forward(r)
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
		if !literal(word.Parts) {
			return nil
		}
	}
	args, err := expand.Fields(nil, call.Args...)
	if err != nil {
		return nil
	}
	return args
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

func innerSSH(s net.Conn, host ssh.Signer) (string, <-chan ssh.NewChannel, error) {
	config := &ssh.ServerConfig{NoClientAuth: true}
	if host != nil {
		config.AddHostKey(host)
	}
	conn, chans, reqs, err := ssh.NewServerConn(s, config)
	if err != nil {
		return "", nil, err
	}
	go ssh.DiscardRequests(reqs)
	return conn.User(), chans, nil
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
