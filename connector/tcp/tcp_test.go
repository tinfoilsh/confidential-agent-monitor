package tcp

import (
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
)

const banner = "SSH-2.0-OpenSSH_9.6\r\n"

// session runs one stream through a Handler: client is the bunker's end and server the upstream's.
type session struct {
	client, server net.Conn
	done           chan struct{}
	mu             sync.Mutex
	titles         []string
	refused        []string
}

func open(t *testing.T, config string) *session {
	t.Helper()
	c, err := Parse([]byte(config))
	if err != nil {
		t.Fatal(err)
	}
	s := &session{done: make(chan struct{})}
	client, agent := net.Pipe()
	server, upstream := net.Pipe()
	s.client, s.server = client, server
	// The gate answers as the Perimeter does: an event captured as invalid is recorded and refused.
	gate := func(_ context.Context, e facts.Event) error {
		o, err := e.Decode()
		s.mu.Lock()
		defer s.mu.Unlock()
		s.titles = append(s.titles, o.Title)
		if err != nil {
			s.refused = append(s.refused, o.Title)
		}
		return err
	}
	dial := func(context.Context, string, string) (net.Conn, error) { return upstream, nil }
	go func() {
		defer close(s.done)
		c.Handler(dial, time.Second)(t.Context(), agent, "network", connector.Target{Network: "tcp", Host: "server.example", Port: 22}, gate)
	}()
	t.Cleanup(func() { client.Close(); server.Close(); <-s.done })
	for _, conn := range []net.Conn{client, server} {
		conn.SetDeadline(time.Now().Add(5 * time.Second))
	}
	return s
}

func (s *session) send(parts ...string) {
	go func() {
		for _, part := range parts {
			if _, err := s.client.Write([]byte(part)); err != nil {
				return
			}
		}
	}()
}

// received is everything the upstream gets until the stream ends.
func (s *session) received(t *testing.T) string {
	t.Helper()
	got, err := io.ReadAll(s.server)
	if err != nil {
		t.Fatalf("upstream read: %v", err)
	}
	return string(got)
}

func (s *session) records() (titles, refused []string) {
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.titles, s.refused
}

func expectRefused(t *testing.T, s *session) {
	t.Helper()
	if got := s.received(t); got != "" {
		t.Errorf("upstream received %q of a refused SSH stream", got)
	}
	want := "SSH to server.example:22 outside an SSH connection"
	if titles, refused := s.records(); len(titles) != 2 || len(refused) != 1 || refused[0] != want {
		t.Errorf("recorded %q, refused %q; want the connect and then a refused %q", titles, refused, want)
	}
	if _, err := s.client.Read(make([]byte, 1)); err == nil {
		t.Error("the client's stream stayed open")
	}
}

func TestRefuseSSH(t *testing.T) {
	s := open(t, `{"hosts":["*"],"refuse_ssh":true}`)
	s.send(banner)
	expectRefused(t, s)
}

func TestRefuseSSHAcrossShortWrites(t *testing.T) {
	for _, parts := range [][]string{{"SS", "H-2.0-x\r\n"}, {"S", "S", "H", "-", "2.0-x\r\n"}, {"SSH", "-"}} {
		s := open(t, `{"hosts":["*"],"refuse_ssh":true}`)
		s.send(parts...)
		expectRefused(t, s)
	}
}

func TestSSHPassesWhenOff(t *testing.T) {
	for _, config := range []string{`{"hosts":["*"]}`, `{"hosts":["*"],"refuse_ssh":false}`} {
		s := open(t, config)
		s.send(banner)
		got := make([]byte, len(banner))
		if _, err := io.ReadFull(s.server, got); err != nil || string(got) != banner {
			t.Errorf("%s: upstream received %q, %v", config, got, err)
		}
		s.client.Close()
		if titles, refused := s.records(); len(titles) != 1 || len(refused) != 0 {
			t.Errorf("%s: recorded %q, refused %q", config, titles, refused)
		}
	}
}

func TestServerSpeaksFirst(t *testing.T) {
	s := open(t, `{"hosts":["*"],"refuse_ssh":true}`)
	greeting := "220 mail.example ESMTP\r\n"
	go s.server.Write([]byte(greeting))
	got := make([]byte, len(greeting))
	if _, err := io.ReadFull(s.client, got); err != nil || string(got) != greeting {
		t.Fatalf("client received %q, %v before sending anything", got, err)
	}
	s.send("EHLO bunker\r\n")
	reply := make([]byte, len("EHLO bunker\r\n"))
	if _, err := io.ReadFull(s.server, reply); err != nil || string(reply) != "EHLO bunker\r\n" {
		t.Fatalf("upstream received %q, %v", reply, err)
	}
}

func TestShortFirstWrites(t *testing.T) {
	// Bytes that cannot begin "SSH-" pass without waiting for more.
	for _, first := range []string{"P", "SX", "SSHv", "ssh-"} {
		s := open(t, `{"hosts":["*"],"refuse_ssh":true}`)
		s.send(first)
		got := make([]byte, len(first))
		if _, err := io.ReadFull(s.server, got); err != nil || string(got) != first {
			t.Errorf("upstream received %q, %v; want %q", got, err, first)
		}
	}
	// A stream that ends inside the prefix was not SSH, so what it sent is delivered.
	for _, first := range []string{"S", "SS", "SSH"} {
		s := open(t, `{"hosts":["*"],"refuse_ssh":true}`)
		go func() { s.client.Write([]byte(first)); s.client.Close() }()
		if got := s.received(t); got != first {
			t.Errorf("upstream received %q; want %q", got, first)
		}
		if _, refused := s.records(); len(refused) != 0 {
			t.Errorf("%q was refused: %q", first, refused)
		}
	}
	// A held prefix is delivered in order ahead of what follows it.
	s := open(t, `{"hosts":["*"],"refuse_ssh":true}`)
	message := "SSH is " + strings.Repeat("not this ", 8)
	s.send("SS", message[2:])
	got := make([]byte, len(message))
	if _, err := io.ReadFull(s.server, got); err != nil || string(got) != message {
		t.Errorf("upstream received %q, %v", got, err)
	}
}
