package email_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
	"github.com/tinfoilsh/confidential-agent-monitor/connector/email"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector/connectortest"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
)

const fetch = "FETCH 1 BODY.PEEK[TEXT]"

var (
	// A command ending in a literal sends its last line only once the server asks for it.
	commands = [][]string{
		{"SELECT INBOX"}, {"SELECT inbox"}, {"SELECT A"}, {`SELECT "B"`}, {`SELECT "C D"`}, {"SELECT {1}", "B"},
		{"EXAMINE B"}, {"UNSELECT"}, {"SELECT Z"}, {fetch},
	}
	literal = regexp.MustCompile(`\{(\d+)\}\r\n$`)
	marker  = regexp.MustCompile(`mailbox (.*)\r\n`)
)

// FuzzSelectedMailbox runs a trace of commands through the connector, and each FETCH must be described by the mailbox the server read.
func FuzzSelectedMailbox(f *testing.F) {
	serve := startIMAP(f)
	f.Add([]byte{2, 3, 9})
	f.Add([]byte{5, 9})
	f.Add([]byte{1, 9})
	f.Fuzz(func(t *testing.T, trace []byte) {
		gate := &connectortest.Gate{Refuse: func(o facts.Observation) bool {
			return o.Parameters["mailbox"] == "B" && (strings.HasPrefix(o.Title, "SELECT ") || strings.HasPrefix(o.Title, "EXAMINE "))
		}}
		client, server := net.Pipe()
		defer client.Close()
		go serve(t.Context(), server, "", connector.Target{}, gate.Gate)
		replies := bufio.NewReader(client)
		read := func(tag string) (string, bool) {
			var all strings.Builder
			for {
				line, err := replies.ReadString('\n')
				if err != nil {
					t.Fatal(err)
				}
				all.WriteString(line)
				if m := literal.FindStringSubmatch(line); m != nil {
					n, _ := strconv.ParseInt(m[1], 10, 64)
					if _, err := io.CopyN(&all, replies, n); err != nil {
						t.Fatal(err)
					}
				}
				if strings.HasPrefix(line, "+") || tag == "" || strings.HasPrefix(line, tag+" ") {
					return all.String(), strings.HasPrefix(line, "+")
				}
			}
		}
		read("")
		for i, b := range append(trace, byte(len(commands)-1)) {
			lines, tag := commands[int(b)%len(commands)], fmt.Sprint("t", i)
			fmt.Fprintf(client, "%s %s\r\n", tag, lines[0])
			out, more := read(tag)
			if more {
				fmt.Fprintf(client, "%s\r\n", lines[1])
				out, _ = read(tag)
			}
			approvals := gate.Approvals()
			// The server has answered every earlier command, so only this one may still hold its approval.
			for _, a := range approvals[:max(len(approvals)-1, 0)] {
				if a.Held {
					t.Errorf("the approval for %s is still held after the server answered it", a.Title)
				}
			}
			read := marker.FindStringSubmatch(out)
			if lines[0] != fetch || read == nil {
				continue
			}
			if described := approvals[len(approvals)-1].Parameters["mailbox"]; described != read[1] {
				t.Errorf("%s read %s but was described as reading %v", tag, read[1], described)
			}
		}
	})
}

func startIMAP(f *testing.F) connector.Serve {
	cert, key, err := connectortest.Certificate()
	if err != nil {
		f.Fatal(err)
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		f.Fatal(err)
	}
	certFile := filepath.Join(f.TempDir(), "cert.pem")
	if err := os.WriteFile(certFile, cert, 0o600); err != nil {
		f.Fatal(err)
	}
	// The connector trusts the system roots.
	f.Setenv("SSL_CERT_FILE", certFile)
	user := imapmemserver.NewUser("agent", "secret")
	for _, name := range []string{"INBOX", "A", "B", "C D"} {
		if err := user.Create(name, nil); err != nil {
			f.Fatal(err)
		}
		if _, err := user.Append(name, strings.NewReader("Subject: test\r\n\r\nmailbox "+name+"\r\n"), &imap.AppendOptions{}); err != nil {
			f.Fatal(err)
		}
	}
	memory := imapmemserver.New()
	memory.AddUser(user)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}})
	if err != nil {
		f.Fatal(err)
	}
	server := imapserver.New(&imapserver.Options{
		NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return memory.NewSession(), nil, nil
		},
		Caps: imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapUnselect: {}},
	})
	go server.Serve(listener)
	f.Cleanup(func() { server.Close() })
	r, err := email.ParseIMAP(json.RawMessage(`{"url": "imaps://` + listener.Addr().String() + `", "user": "agent"}`))
	if err != nil {
		f.Fatal(err)
	}
	return r.Preauthenticated(new(net.Dialer).DialContext, func(context.Context) (string, error) { return "secret", nil }, "test")
}
