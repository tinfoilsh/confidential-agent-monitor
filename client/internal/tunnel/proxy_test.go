package tunnel

import (
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// viaProxy sends request to the session's proxy in one write, ends its side, and returns all that comes back.
func viaProxy(t *testing.T, session *Session, request string) string {
	t.Helper()
	port, err := session.listen("127.0.0.1", 0, false, session.proxy)
	if err != nil {
		t.Fatal(err)
	}
	return viaAddress(t, "127.0.0.1:"+strconv.Itoa(port), request)
}

func viaAddress(t *testing.T, address, request string) string {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	conn.(*net.TCPConn).CloseWrite()
	answer, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	return string(answer)
}

// upstream is a host behind the fake SOCKS server that reads until its client has finished, reports what it got on
// received, and then answers.
func upstream(received chan<- string, answer string) func(string) func(net.Conn) {
	return func(target string) func(net.Conn) {
		if strings.HasPrefix(target, "refused.") {
			return nil
		}
		return func(conn net.Conn) {
			data, _ := io.ReadAll(conn)
			received <- target + "\n" + string(data)
			io.WriteString(conn, answer)
		}
	}
}

func TestProxyConnect(t *testing.T) {
	received := make(chan string, 1)
	session := testSession(t, "", upstream(received, "and back"))
	// The first bytes of the tunnel arrive with the request, and the answer comes after the client has finished.
	answer := viaProxy(t, session, "CONNECT Example.com:8443 HTTP/1.1\r\nHost: example.com:8443\r\nProxy-Connection: keep-alive\r\n\r\nthrough the tunnel")
	if want := "HTTP/1.1 200 Connection established\r\n\r\nand back"; answer != want {
		t.Errorf("client got %q, want %q", answer, want)
	}
	if got, want := <-received, "example.com:8443\nthrough the tunnel"; got != want {
		t.Errorf("upstream got %q, want %q", got, want)
	}

	viaProxy(t, session, "CONNECT example.com HTTP/1.1\r\n\r\n")
	if got, want := <-received, "example.com:443\n"; got != want {
		t.Errorf("upstream got %q, want %q", got, want)
	}
}

func TestProxyRequest(t *testing.T) {
	received := make(chan string, 1)
	const answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	session := testSession(t, "", upstream(received, answer))
	tests := []struct {
		name, request, want string
	}{
		{name: "body in the packet of the head",
			request: "POST http://Example.com:8080/a/b?x=1&y=%20#top HTTP/1.1\r\nHost: other.example\r\nProxy-Connection: keep-alive\r\n" +
				"X-Custom: one\r\nx-custom:two \r\nPROXY-AUTHORIZATION: Basic abc\r\nContent-Length: 5\r\nConnection: keep-alive\r\nAccept:\r\n\r\nhello",
			want: "example.com:8080\nPOST /a/b?x=1&y=%20 HTTP/1.1\r\nHost: Example.com:8080\r\nConnection: close\r\n" +
				"X-Custom: one\r\nx-custom: two \r\nContent-Length: 5\r\nAccept: \r\n\r\nhello"},
		{name: "no path", request: "GET http://example.com HTTP/1.0\r\n\r\n",
			want: "example.com:80\nGET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"},
		{name: "query without a path", request: "GET http://example.com?q HTTP/1.1\r\n\r\n",
			want: "example.com:80\nGET /?q HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"},
		{name: "IPv6 host", request: "HEAD http://[::1]:81/ HTTP/1.1\r\n\r\n",
			want: "::1:81\nHEAD / HTTP/1.1\r\nHost: [::1]:81\r\nConnection: close\r\n\r\n"},
		{name: "port zero means the default", request: "GET http://example.com:0/ HTTP/1.1\r\n\r\n",
			want: "example.com:80\nGET / HTTP/1.1\r\nHost: example.com:0\r\nConnection: close\r\n\r\n"},
		{name: "characters that a URL should escape", request: "GET http://example.com/a|b/{c}/%zz/\xc3\xa9?d=\"e\"&f=%2F#g HTTP/1.1\r\n\r\n",
			want: "example.com:80\nGET /a|b/{c}/%zz/\xc3\xa9?d=\"e\"&f=%2F HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"},
		{name: "question mark without a query", request: "GET http://example.com/a? HTTP/1.1\r\n\r\n",
			want: "example.com:80\nGET /a HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"},
		{name: "folded header", request: "GET http://example.com/ HTTP/1.1\r\nX-Long: a\r\n b\r\nX-Next: c\r\n\r\n",
			want: "example.com:80\nGET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nX-Long: a\r\n b\r\nX-Next: c\r\n\r\n"},
		{name: "lines that end without a carriage return", request: "GET http://example.com/ HTTP/1.1\nX-One: 1\n\nbody",
			want: "example.com:80\nGET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nX-One: 1\r\n\r\nbody"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := viaProxy(t, session, test.request); got != answer {
				t.Errorf("client got %q, want %q", got, answer)
			}
			if got := <-received; got != test.want {
				t.Errorf("upstream got\n%q, want\n%q", got, test.want)
			}
		})
	}
}

func TestProxyRefusals(t *testing.T) {
	session := testSession(t, "", upstream(make(chan string, 1), ""))
	const refused = "HTTP/1.1 502 Perimeter forwarding failed\r\n"
	tests := []struct {
		name, request, status, detail string
	}{
		{name: "no host", request: "GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n", status: refused, detail: "proxy request needs a host\n"},
		{name: "credentials in the URL", request: "GET http://user:secret@example.com/ HTTP/1.1\r\n\r\n", status: refused, detail: "proxy request needs a host\n"},
		{name: "HTTPS without CONNECT", request: "GET https://example.com/ HTTP/1.1\r\n\r\n", status: refused, detail: "use CONNECT for HTTPS\n"},
		{name: "port that is no number", request: "CONNECT example.com:https HTTP/1.1\r\n\r\n", status: refused, detail: "parse \"//example.com:https\": invalid port \":https\" after host\n"},
		{name: "port out of range", request: "CONNECT example.com:65536 HTTP/1.1\r\n\r\n", status: refused, detail: "invalid forwarding target\n"},
		{name: "port beyond any number", request: "GET http://example.com:99999999999999999999/ HTTP/1.1\r\n\r\n", status: refused, detail: "strconv.Atoi: parsing \"99999999999999999999\": value out of range\n"},
		{name: "unclosed bracket", request: "CONNECT [::1:443 HTTP/1.1\r\n\r\n", status: refused, detail: "parse \"//[::1:443\": missing ']' in host\n"},
		{name: "asterisk", request: "OPTIONS * HTTP/1.1\r\n\r\n", status: refused, detail: "proxy request needs a host\n"},
		{name: "refused by the Perimeter", request: "CONNECT refused.example:443 HTTP/1.1\r\n\r\n", status: refused,
			detail: "the Perimeter refused refused.example:443; check connection access and readiness, or select one with --connection NAME\n"},
		{name: "refusal to a HEAD has no body", request: "HEAD https://example.com/ HTTP/1.1\r\n\r\n", status: refused},
		{name: "unknown method", request: "TRACE http://example.com/ HTTP/1.1\r\n\r\n", status: "HTTP/1.1 501 Unsupported method\r\n", detail: "the proxy does not forward TRACE\n"},
		{name: "no HTTP version", request: "GET http://example.com/\r\n\r\n", status: "HTTP/1.1 400 Bad request\r\n", detail: "the proxy takes HTTP/1 requests\n"},
		{name: "header without a colon", request: "GET http://example.com/ HTTP/1.1\r\nnonsense\r\n\r\n", status: "HTTP/1.1 400 Bad request\r\n", detail: "the request has a malformed header\n"},
		{name: "space in a header name", request: "GET http://example.com/ HTTP/1.1\r\nX Y: 1\r\n\r\n", status: "HTTP/1.1 400 Bad request\r\n", detail: "the request has a malformed header\n"},
		{name: "request line too long", request: "GET http://example.com/" + strings.Repeat("a", maxLine) + " HTTP/1.1\r\n\r\n", status: "HTTP/1.1 414 Request-URI Too Long\r\n", detail: "the request line is too long\n"},
		{name: "header too long", request: "GET http://example.com/ HTTP/1.1\r\nX: " + strings.Repeat("a", maxLine) + "\r\n\r\n",
			status: "HTTP/1.1 431 Request Header Fields Too Large\r\n", detail: "the request has too many or too long headers\n"},
		{name: "too many headers", request: "GET http://example.com/ HTTP/1.1\r\n" + strings.Repeat("X: 1\r\n", maxHeaders) + "\r\n",
			status: "HTTP/1.1 431 Request Header Fields Too Large\r\n", detail: "the request has too many or too long headers\n"},
		{name: "nothing", request: ""},
		{name: "head cut short", request: "GET http://example.com/ HTTP/1.1\r\nX: 1\r\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			answer := viaProxy(t, session, test.request)
			head, body, _ := strings.Cut(answer, "\r\n\r\n")
			if !strings.HasPrefix(answer, test.status) || body != test.detail || test.status == "" && answer != "" {
				t.Errorf("client got %q, want %q with %q", answer, test.status, test.detail)
			}
			if test.status != "" && !strings.Contains(head, "\r\nConnection: close") {
				t.Errorf("answer %q keeps the connection", head)
			}
		})
	}
}

func TestProxyKeepsTheMostHeaders(t *testing.T) {
	received := make(chan string, 1)
	session := testSession(t, "", upstream(received, ""))
	viaProxy(t, session, "GET http://example.com/ HTTP/1.1\r\n"+strings.Repeat("X: 1\r\n", maxHeaders-1)+"\r\n")
	if got := strings.Count(<-received, "X: 1\r\n"); got != maxHeaders-1 {
		t.Errorf("upstream got %d headers, want %d", got, maxHeaders-1)
	}
}

func TestCutAuthority(t *testing.T) {
	for target, want := range map[string][2]string{
		"http://Example.com:8080/a?b=c#d": {"http://Example.com:8080", "/a?b=c#d"},
		"http://example.com?q":            {"http://example.com", "?q"},
		"http://example.com":              {"http://example.com", ""},
		"https://[::1]:443/":              {"https://[::1]:443", "/"},
		"/only/a/path?u=http://x/y":       {"/only/a/path?u=http://x", "/y"},
		"/only/a/path":                    {"/only/a/path", ""},
		"*":                               {"*", ""},
	} {
		if base, rest := cutAuthority(target); base != want[0] || rest != want[1] {
			t.Errorf("cutAuthority(%q) = %q, %q, want %q, %q", target, base, rest, want[0], want[1])
		}
	}
}
