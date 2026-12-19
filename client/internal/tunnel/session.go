package tunnel

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/tinfoilsh/confidential-agent-monitor/client/agent"
	"golang.org/x/net/idna"
	"golang.org/x/net/proxy"
)

const (
	// sessionRoot keeps the path of the control socket within the limit of a Unix socket's path on macOS.
	sessionRoot    = "/tmp"
	sessionPattern = "perimeter-"
	controlSocket  = "ssh"
	controlCheck   = "check"
	controlForward = "forward"

	loopback = "127.0.0.1"
	// perimeterSuffix ends the name that the Perimeter gives each connection.
	perimeterSuffix = ".perimeter"
	httpPort        = 80
	httpsPort       = 443
	maxPort         = 65535
	// anyPort has the system choose a free port.
	anyPort = 0
	// noMatch is the score of a connection that does not serve a host.
	noMatch = -1
	// maxSOCKSName is the longest name that a SOCKS5 request carries.
	maxSOCKSName = 255

	sshAliveSeconds = 15
	sshAliveCount   = 2

	setupTimeout   = 15 * time.Second
	controlTimeout = 10 * time.Second
	probeTimeout   = 5 * time.Second
	stopTimeout    = 2 * time.Second
	socketPoll     = 20 * time.Millisecond
	acceptRetry    = 50 * time.Millisecond
)

var errTarget = errors.New("invalid forwarding target")

// names converts a name outside ASCII as resolvers do, and allows characters such as _ that hosts carry in practice.
var names = idna.New(idna.MapForLookup(), idna.StrictDomainName(false))

// Session is one SSH connection to the Perimeter that carries the traffic of a command: a SOCKS listener that OpenSSH
// serves, and this process's own listeners in front of it.
type Session struct {
	client    *Client
	api       agent.API
	directory string
	socksPort int
	master    *exec.Cmd
	// exited closes when master has ended. log holds what it reported.
	exited chan struct{}
	log    *os.File

	lock        sync.Mutex
	listeners   []net.Listener
	active      map[*net.TCPConn]struct{}
	connections []agent.Connection
	routes      []agent.Connection
}

// Open connects to the Perimeter and has OpenSSH serve SOCKS on a loopback port. It gives up when ctx ends. The
// caller closes the session.
func Open(ctx context.Context, client *Client) (session *Session, err error) {
	s := &Session{client: client, api: agent.API{Caller: client}, active: map[*net.TCPConn]struct{}{}}
	defer func() {
		if err != nil {
			s.Close()
			session, err = nil, ended(ctx, err)
		}
	}()
	if s.directory, err = os.MkdirTemp(sessionRoot, sessionPattern); err != nil {
		return nil, err
	}
	socket := s.socket()
	client.control.Store(&socket)
	if s.log, err = scratch(); err != nil {
		return nil, err
	}
	command := append(client.ssh(true), "-o", "ControlPersist=no", "-o", "ClearAllForwardings=yes",
		"-o", "ServerAliveInterval="+strconv.Itoa(sshAliveSeconds), "-o", "ServerAliveCountMax="+strconv.Itoa(sshAliveCount),
		"-N", endOfOptions, client.SSHHost)
	master := exec.Command(command[0], command[1:]...)
	master.Env, master.Stderr = client.Env, s.log
	// In a session of its own, ssh does not get the terminal's Ctrl-C and lasts until Close.
	master.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err = master.Start(); err != nil {
		return nil, err
	}
	s.master, s.exited = master, make(chan struct{})
	go func() { master.Wait(); close(s.exited) }()

	deadline := time.Now().Add(min(client.Timeout, setupTimeout))
	for {
		if _, missing := os.Stat(socket); missing == nil {
			break
		}
		if err = s.Check(); err != nil {
			return nil, err
		}
		if !time.Now().Before(deadline) {
			return nil, errors.New("SSH setup timed out; check the endpoint, paired key and pinned host key")
		}
		select {
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		case <-time.After(socketPoll):
		}
	}
	if err = s.control(ctx, controlCheck); err != nil {
		return nil, err
	}
	// OpenSSH owns the port once the forward succeeds. If another process binds it first, the forward fails, so
	// no command ever runs against somebody else's listener.
	reservation, err := net.Listen("tcp", net.JoinHostPort(loopback, strconv.Itoa(anyPort)))
	if err != nil {
		return nil, err
	}
	s.socksPort = reservation.Addr().(*net.TCPAddr).Port
	reservation.Close()
	if err = s.control(ctx, controlForward, "-D", s.socks()); err != nil {
		return nil, err
	}
	probe, err := (&net.Dialer{Timeout: probeTimeout}).DialContext(ctx, "tcp", s.socks())
	if err != nil {
		return nil, err
	}
	probe.Close()
	return s, nil
}

// Close ends the session's listeners and streams, its SSH connection and its directory.
func (s *Session) Close() {
	s.lock.Lock()
	for _, listener := range s.listeners {
		listener.Close()
	}
	for conn := range s.active {
		conn.Close()
	}
	s.lock.Unlock()
	if s.master != nil {
		s.master.Process.Signal(syscall.SIGTERM)
		select {
		case <-s.exited:
		case <-time.After(stopTimeout):
			s.master.Process.Kill()
			<-s.exited
		}
	}
	s.client.control.Store(nil)
	if s.log != nil {
		s.log.Close()
	}
	if s.directory != "" {
		os.RemoveAll(s.directory)
	}
}

// Check fails once the SSH connection has ended, with what ssh reported.
func (s *Session) Check() error {
	select {
	case <-s.exited:
		detail := sshFailure(written(s.log))
		return fmt.Errorf("SSH tunnel stopped: %s", cmp.Or(detail, strconv.Itoa(returnCode(s.master.ProcessState))))
	default:
		return nil
	}
}

// Directory is the session's private directory, which Close removes.
func (s *Session) Directory() string { return s.directory }

// SOCKSPort is the loopback port on which OpenSSH serves SOCKS through the Perimeter.
func (s *Session) SOCKSPort() int { return s.socksPort }

// Connections lists the HTTP connections that the last Environment set up.
func (s *Session) Connections() []agent.Connection {
	s.lock.Lock()
	defer s.lock.Unlock()
	return s.connections
}

func (s *Session) socket() string { return filepath.Join(s.directory, controlSocket) }

func (s *Session) socks() string { return net.JoinHostPort(loopback, strconv.Itoa(s.socksPort)) }

// control has the session's SSH connection act as ssh -O asks.
func (s *Session) control(ctx context.Context, action string, options ...string) error {
	ctx, cancel := context.WithTimeout(ctx, controlTimeout)
	defer cancel()
	arguments := append([]string{"-F", os.DevNull, "-S", s.socket(), "-O", action, "-o", "ExitOnForwardFailure=yes"}, options...)
	command := exec.CommandContext(ctx, sshProgram, append(arguments, endOfOptions, s.client.SSHHost)...)
	var failure bytes.Buffer
	command.Env, command.Stderr = s.client.Env, &failure
	err := command.Run()
	if err != nil && ctx.Err() != nil {
		return fmt.Errorf("SSH %s timed out", action)
	}
	if _, exited := err.(*exec.ExitError); exited {
		return fmt.Errorf("SSH %s failed: %s", action, text(failure.Bytes()))
	}
	return err
}

// stream is a connection through the Perimeter that its session can end.
type stream struct {
	*net.TCPConn
	session *Session
}

func (c *stream) Close() error {
	c.session.lock.Lock()
	delete(c.session.active, c.TCPConn)
	c.session.lock.Unlock()
	return c.TCPConn.Close()
}

// tracker connects the SOCKS dialer to the session's SOCKS listener, and registers the stream with the session.
type tracker struct {
	session *Session
	stream  *stream
	err     error
}

func (t *tracker) Dial(network, address string) (net.Conn, error) {
	return t.DialContext(context.Background(), network, address)
}

func (t *tracker) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		t.err = err
		return nil, err
	}
	t.stream = &stream{conn.(*net.TCPConn), t.session}
	t.session.lock.Lock()
	t.session.active[t.stream.TCPConn] = struct{}{}
	t.session.lock.Unlock()
	return t.stream, nil
}

// Dial connects to host:port through the Perimeter. The caller closes the connection.
func (s *Session) Dial(host string, port int) (net.Conn, error) {
	if err := s.Check(); err != nil {
		return nil, err
	}
	host, err := s.route(host, port)
	if err != nil {
		return nil, err
	}
	name, err := forwardName(host)
	if err != nil || port <= 0 || port > maxPort {
		return nil, errTarget
	}
	forward := &tracker{session: s}
	dialer, err := proxy.SOCKS5("tcp", s.socks(), nil, forward)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), min(s.client.Timeout, setupTimeout))
	defer cancel()
	_, err = dialer.(proxy.ContextDialer).DialContext(ctx, "tcp", net.JoinHostPort(name, strconv.Itoa(port)))
	var failure *net.OpError
	var transport net.Error
	switch {
	case err == nil:
		// The stream itself, not the dialer's wrapper of it, can end writing alone.
		return forward.stream, nil
	case forward.err != nil:
		return nil, forward.err
	case !errors.As(err, &failure):
		return nil, err
	case errors.Is(failure.Err, io.EOF) || errors.Is(failure.Err, io.ErrUnexpectedEOF):
		return nil, errors.New("Perimeter tunnel closed")
	case errors.As(failure.Err, &transport):
		return nil, failure.Err
	}
	// What remains is an answer of the SOCKS server other than success.
	return nil, fmt.Errorf("the Perimeter refused %s:%d; check connection access and readiness, or select one with --connection NAME", host, port)
}

// route names the connection that carries host for a session limited to selected connections: the one that matches
// the most of the name, by the origin of a credential slot or by a pattern of its hosts.
func (s *Session) route(host string, port int) (string, error) {
	s.lock.Lock()
	routes := s.routes
	s.lock.Unlock()
	if len(routes) == 0 || strings.HasSuffix(strings.ToLower(host), perimeterSuffix) {
		return host, nil
	}
	host = strings.ToLower(host)
	var matches []string
	best := noMatch
	for _, connection := range routes {
		score := noMatch
		for _, slot := range connection.Slots {
			origin, err := url.Parse(slot.Origin)
			if err != nil {
				continue
			}
			at, _ := strconv.Atoi(origin.Port())
			if at == 0 {
				at = httpsPort
			}
			if strings.ToLower(origin.Hostname()) == host && at == port {
				score = len(host)
			}
		}
		if port == httpPort || port == httpsPort {
			for _, pattern := range connection.Hosts {
				if matched, _ := path.Match(pattern, host); matched {
					score = max(score, len(pattern))
				}
			}
		}
		if score > best {
			best, matches = score, []string{connection.Name}
		} else if score > noMatch && score == best {
			matches = append(matches, connection.Name)
		}
	}
	if len(matches) > 1 {
		return "", fmt.Errorf("ambiguous route to %s; select an HTTP connection with --connection NAME", host)
	}
	if len(matches) == 1 {
		host = matches[0] + perimeterSuffix
	}
	return host, nil
}

// forwardName is host in ASCII, as a SOCKS request carries a name.
func forwardName(host string) (string, error) {
	// An ASCII name passes as it is: the conversion would lower its case, and the Perimeter tells connection names
	// apart by case.
	if strings.ContainsFunc(host, func(r rune) bool { return r >= utf8.RuneSelf }) {
		converted, err := names.ToASCII(host)
		if err != nil {
			return "", err
		}
		host = converted
	}
	if len(host) > maxSOCKSName {
		return "", errTarget
	}
	return host, nil
}

// listen serves each connection to host:port with handle until the session closes, and returns the port that it
// bound, which is a free one for port 0.
func (s *Session) listen(host string, port int, exclusive bool, handle func(net.Conn)) (int, error) {
	var config net.ListenConfig
	if exclusive {
		// Go sets SO_REUSEADDR on its listeners. Without it, a port that is taken in any way fails here rather than
		// being shared, as it must for a port that MCP clients are told is this session's.
		config.Control = func(_, _ string, raw syscall.RawConn) (err error) {
			if failure := raw.Control(func(fd uintptr) {
				err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 0)
			}); failure != nil {
				return failure
			}
			return err
		}
	}
	listener, err := config.Listen(context.Background(), "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return 0, err
	}
	s.lock.Lock()
	s.listeners = append(s.listeners, listener)
	s.lock.Unlock()
	go func() {
		for {
			conn, err := listener.Accept()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				time.Sleep(acceptRetry)
				continue
			}
			go handle(conn)
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port, nil
}
