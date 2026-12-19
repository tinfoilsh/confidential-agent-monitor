package tunnel

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// maxLine limits the first line and each header line of a request, and maxHeaders the number of header lines.
	maxLine    = 65536
	maxHeaders = 100
	// lingerTimeout is how long a refused client may go on sending before the connection closes.
	lingerTimeout = time.Second

	httpVersion        = "HTTP/1.1"
	httpVersionPrefix  = "HTTP/1."
	closeHeader        = "Connection: close\r\n"
	connectEstablished = httpVersion + " 200 Connection established\r\n\r\n"
	// requestLineWords is the method, the target and the version of a request.
	requestLineWords = 3
)

var (
	proxyMethods = []string{http.MethodConnect, http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodHead, http.MethodOptions}
	// hopHeaders are for the proxy itself, which names the host and ends the connection in its own words.
	hopHeaders = []string{"host", "connection", "proxy-connection", "proxy-authorization"}

	errLongLine = errors.New("line too long")
)

// refusal answers a request that the proxy does not forward.
type refusal struct {
	status         int
	reason, detail string
}

func (r *refusal) Error() string { return r.reason + ": " + r.detail }

// requestHead is the first line and the headers of a request to the proxy, as its client wrote them.
type requestHead struct {
	method, target string
	headers        []setting
}

// readLine reads a line with its end, and fails for one longer than limit.
func readLine(reader *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		part, err := reader.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > limit {
			return nil, errLongLine
		}
		if err != bufio.ErrBufferFull {
			return line, err
		}
	}
}

// readHead reads a request up to the empty line that ends its headers. The headers stay as written, because net/http
// would change their names, their order and the framing of the body.
func readHead(reader *bufio.Reader) (head requestHead, err error) {
	line, err := readLine(reader, maxLine)
	if err == errLongLine {
		return head, &refusal{http.StatusRequestURITooLong, "Request-URI Too Long", "the request line is too long"}
	} else if err != nil {
		return head, err
	}
	words := strings.Fields(string(line))
	if len(words) != requestLineWords || !strings.HasPrefix(words[2], httpVersionPrefix) {
		return head, &refusal{http.StatusBadRequest, "Bad request", "the proxy takes HTTP/1 requests"}
	}
	head.method, head.target = words[0], words[1]
	for count := 1; ; count++ {
		line, err := readLine(reader, maxLine)
		text := strings.TrimRight(string(line), "\r\n")
		if err == errLongLine || count > maxHeaders && text != "" {
			return head, &refusal{http.StatusRequestHeaderFieldsTooLarge, "Request Header Fields Too Large", "the request has too many or too long headers"}
		} else if err != nil {
			return head, err
		}
		name, value, found := strings.Cut(text, ":")
		switch {
		case text == "":
			if !slices.Contains(proxyMethods, head.method) {
				return head, &refusal{http.StatusNotImplemented, "Unsupported method", "the proxy does not forward " + head.method}
			}
			return head, nil
		case (text[0] == ' ' || text[0] == '\t') && len(head.headers) > 0:
			// A folded header goes upstream folded.
			head.headers[len(head.headers)-1].value += "\r\n" + text
		case !found || name == "" || strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r > '~' }):
			return head, &refusal{http.StatusBadRequest, "Bad request", "the request has a malformed header"}
		default:
			head.headers = append(head.headers, setting{name, strings.TrimLeft(value, " \t")})
		}
	}
}

// proxy serves one request of an HTTP proxy: a CONNECT tunnel, or a plain HTTP request for an absolute URL.
func (s *Session) proxy(client net.Conn) {
	defer client.Close()
	reader := bufio.NewReader(client)
	head, err := readHead(reader)
	if err == nil {
		err = s.forward(client, reader, head)
	}
	var refused *refusal
	if errors.As(err, &refused) {
		body := refused.detail + "\n"
		answer := fmt.Sprintf("%s %d %s\r\n%s: text/plain; charset=utf-8\r\n%sContent-Length: %d\r\n\r\n",
			httpVersion, refused.status, refused.reason, headerContentType, closeHeader, len(body))
		if head.method != http.MethodHead {
			answer += body
		}
		io.WriteString(client, answer)
		// Closing on unread input resets the connection, and the client can lose the answer. So what a client
		// still sends is read for a moment first.
		if half, ok := client.(*net.TCPConn); ok {
			half.CloseWrite()
			half.SetReadDeadline(time.Now().Add(lingerTimeout))
			io.Copy(io.Discard, reader)
		}
	}
}

// cutAuthority splits an absolute URL after its authority. The rest goes upstream byte for byte, which the decoding
// and encoding of net/url would not keep.
func cutAuthority(target string) (base, rest string) {
	_, after, found := strings.Cut(target, "://")
	if end := strings.IndexAny(after, "/?#"); found && end >= 0 {
		end += len(target) - len(after)
		return target[:end], target[end:]
	}
	return target, ""
}

// forward connects a request to its host through the Perimeter and relays the rest. reader is client behind a buffer
// that may hold what the client sent right after the head. A failure is answered only while nothing has gone out.
func (s *Session) forward(client net.Conn, reader *bufio.Reader, head requestHead) error {
	failed := func(err error) error {
		return &refusal{http.StatusBadGateway, "Perimeter forwarding failed", err.Error()}
	}
	connect := head.method == http.MethodConnect
	base, rest := "//"+head.target, ""
	if !connect {
		base, rest = cutAuthority(head.target)
	}
	target, err := url.Parse(base)
	if err != nil {
		return failed(err)
	}
	port, err := strconv.Atoi(cmp.Or(target.Port(), "0"))
	switch {
	case target.User != nil || target.Hostname() == "":
		return failed(errors.New("proxy request needs a host"))
	case !connect && target.Scheme != plainScheme:
		return failed(errors.New("use CONNECT for HTTPS"))
	case err != nil:
		return failed(err)
	case port == 0 && connect:
		port = httpsPort
	case port == 0:
		port = httpPort
	}
	upstream, err := s.Dial(strings.ToLower(target.Hostname()), port)
	if err != nil {
		return failed(err)
	}
	defer upstream.Close()
	if connect {
		_, err = io.WriteString(client, connectEstablished)
	} else {
		rest, _, _ = strings.Cut(rest, "#")
		path, query, _ := strings.Cut(rest, "?")
		var request strings.Builder
		fmt.Fprintf(&request, "%s %s", head.method, cmp.Or(path, "/"))
		if query != "" {
			request.WriteString("?" + query)
		}
		fmt.Fprintf(&request, " %s\r\nHost: %s\r\n%s", httpVersion, target.Host, closeHeader)
		for _, header := range head.headers {
			if !slices.Contains(hopHeaders, strings.ToLower(header.name)) {
				request.WriteString(header.name + ": " + header.value + "\r\n")
			}
		}
		_, err = io.WriteString(upstream, request.String()+"\r\n")
	}
	if err != nil {
		return failed(err)
	}
	relay(client, reader, upstream)
	return nil
}

// forwardTo serves a connection by relaying it to port 80 of host through the Perimeter.
func (s *Session) forwardTo(host string) func(net.Conn) {
	return func(client net.Conn) {
		defer client.Close()
		// A failure only closes the connection, which tells an MCP client that its request did not complete.
		upstream, err := s.Dial(host, httpPort)
		if err != nil {
			return
		}
		defer upstream.Close()
		relay(client, client, upstream)
	}
}

// relay copies between client and upstream until both directions end. The end of one direction passes on as the end
// of writing alone, so that an answer still arrives after a client has finished its request. sent is what client sends.
func relay(client net.Conn, sent io.Reader, upstream net.Conn) {
	pass := func(to net.Conn, from io.Reader) {
		if _, err := io.Copy(to, from); err != nil {
			client.Close()
			upstream.Close()
		} else if half, ok := to.(interface{ CloseWrite() error }); ok {
			half.CloseWrite()
		}
	}
	var up sync.WaitGroup
	up.Go(func() { pass(upstream, sent) })
	pass(client, upstream)
	up.Wait()
}
