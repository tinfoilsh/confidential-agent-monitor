package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"github.com/tinfoilsh/confidential-agent-monitor/core/transport/netx"
)

const (
	httpsPort = 443
	httpPort  = 80

	bodyNone    = "none"
	bodyOpaque  = "opaque"
	BodyJSON    = "json"
	bodyForm    = "form"
	bodyAny     = "any"
	bodyGraphQL = "graphql"

	HostChars = "abcdefghijklmnopqrstuvwxyz0123456789.-:"

	SignInAction = "session.sign-in"

	gitPushMediaType = "application/x-git-receive-pack-request"
	gitBranchRefs    = "refs/heads/"
	// A line of Git's protocol starts with its length in this many hex digits, which the length counts.
	pktLineLengthDigits = 4

	// Go's HTTP/2 client writes a request body through a buffer of at most this size.
	HTTP2WriteBufferBytes = 512 << 10
)

var (
	methods         = []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions}
	methodOverrides = []string{"X-Http-Method-Override", "X-Http-Method", "X-Method-Override"}
	jsonMediaTypes  = []string{"application/json", "text/json", "application/x-amz-json-1.0", "application/x-amz-json-1.1"}

	errNoncanonicalPath = errors.New("the path is not canonical")

	// A Git object ID is a SHA-1 or SHA-256 hash in hex.
	objectID = regexp.MustCompile(`\A(?:[[:xdigit:]]{40}|[[:xdigit:]]{64})\z`)

	customEffects = []string{"execute", "send"}
)

type Setup struct {
	Hosts         []string
	Preset        *Preset
	MatchOnly     bool
	title, origin string
	base          string
	slots         Slots
	resources     map[string]facts.ResourceKind
}

type Handler struct {
	*Setup
	Transport   http.RoundTripper
	TLS         func(ctx context.Context, host string) *tls.Config
	Placeholder func(name string) string
	Secret      func(ctx context.Context, name string) (string, error)
	Prepare     PrepareRequest
	MaxBody     int64
	ParseLimit  int64
	// Parsing, when set, bounds the body bytes being parsed and decided at once.
	Parsing Budget
	// Holding, when set, bounds the bytes of bodies over ParseLimit held until sent; it is required to filter them.
	Holding Budget
}

type Budget interface {
	Acquire(ctx context.Context, n int64) error
	Release(n int64)
}

// A PrepareRequest that rewrites the body leaves the body facts describing the rewritten body.
type PrepareRequest func(*http.Request, *HTTPFacts) (http.RoundTripper, error)

func (h Handler) Serve(ctx context.Context, conn net.Conn, _ string, target connector.Target, gate connector.Gate) {
	c := conn
	if target.Port != httpPort {
		c = tls.Server(conn, h.TLS(ctx, target.Host))
	}
	netx.ServeConn(ctx, c, &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decided, sent, err := h.hold(r)
		if err != nil {
			http.Error(w, "the connector is busy", http.StatusServiceUnavailable)
			return
		}
		defer sent()
		request := h.parseRequest(r, target.Host, target.Port)
		upstreamTransport := h.Transport
		if h.Prepare != nil && request.Invalid == "" {
			prepared := r.Clone(r.Context())
			responseTransport, err := h.Prepare(prepared, request.HTTP)
			if err != nil {
				request.Invalid = strings.ToValidUTF8(err.Error(), "�")
			} else {
				r = prepared
				parsed := request.HTTP.Body
				request = newRequest(r)
				if err := request.capture(&h, r, parsed); err != nil {
					request.Invalid = strings.ToValidUTF8(err.Error(), "�")
				}
				if responseTransport != nil {
					upstreamTransport = responseTransport
				}
			}
		}
		err = gate(r.Context(), facts.Capture(request.Describe(h.Setup)))
		decided()
		body := &sending{ReadCloser: r.Body, sent: sent, rewind: r.GetBody}
		r.Body = body
		if r.GetBody != nil {
			r.GetBody = body.getBody
		}
		if err != nil {
			log.Printf("refused %s %s%s: %v", r.Method, r.Host, r.URL.Path, err)
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		if request.answer != nil {
			request.answer(w, r)
			return
		}
		upstream := placing{upstreamTransport, request.place, h.Secret}
		if request.HTTP.WebSocket {
			h.serveWebSocket(ctx, conn, w, r, request, gate, upstream)
			return
		}
		// The upstream can answer before the body is forwarded, and net/http closes an unread body once the answer starts.
		http.NewResponseController(w).EnableFullDuplex()
		proxy(upstream).ServeHTTP(w, r)
	})})
}

// A body's held bytes are kept until sent, and are held first so a request waiting for room holds no parse budget.
func (h Handler) hold(r *http.Request) (decided, sent func(), err error) {
	sent = func() {}
	if n := h.held(r); n > 0 {
		if err := h.Holding.Acquire(r.Context(), n); err != nil {
			return nil, nil, err
		}
		sent = sync.OnceFunc(func() { h.Holding.Release(n) })
	}
	decided, err = h.budget(r.Context(), r.ContentLength)
	if err != nil {
		sent()
		return nil, nil, err
	}
	return decided, sent, nil
}

// held is what a body costs until sent: the bytes read ahead to describe it, and the HTTP/2 transport's write buffer.
func (h Handler) held(r *http.Request) int64 {
	n := r.ContentLength
	if h.Holding == nil || n == 0 || r.Body == nil || r.Body == http.NoBody {
		return 0
	}
	write := int64(HTTP2WriteBufferBytes)
	if n > 0 && n < write {
		write = n + 1
	}
	if n > h.ParseLimit && h.filterPaths(r) != nil {
		return n + write
	}
	if n < 0 || n > h.ParseLimit {
		n = h.ParseLimit + 1
	}
	return n + write
}

// A body counts against the parse budget at its declared length, or the parse limit, until its request is decided.
func (h Handler) budget(ctx context.Context, size int64) (decided func(), err error) {
	if h.Parsing == nil {
		return func() {}, nil
	}
	n := h.ParseLimit
	if size >= 0 {
		n = min(size, n)
	}
	if err := h.Parsing.Acquire(ctx, n); err != nil {
		return nil, err
	}
	return func() { h.Parsing.Release(n) }, nil
}

// A body over the parse limit is read up to MaxBody, and filtered, only when it is JSON of a declared length that
// the preset can filter.
func (h *Handler) filterPaths(r *http.Request) *bodyPaths {
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if h.Preset == nil || h.Holding == nil || r.ContentLength < 0 || r.ContentLength > h.MaxBody || !jsonMediaType(mediaType) || len(r.Header.Values("Content-Encoding")) > 0 {
		return nil
	}
	return h.Preset.paths
}

func jsonMediaType(mediaType string) bool {
	return slices.Contains(jsonMediaTypes, mediaType) || strings.HasSuffix(mediaType, "+json")
}

type sending struct {
	io.ReadCloser
	sent   func()
	mu     sync.Mutex
	rewind func() (io.ReadCloser, error)
}

func (s *sending) Read(p []byte) (int, error) {
	n, err := s.ReadCloser.Read(p)
	if err == io.EOF {
		s.done()
	}
	return n, err
}

func (s *sending) Close() error {
	s.done()
	return s.ReadCloser.Close()
}

// done returns the body's credit and lets go of its bytes, so the transport can no longer retry the request.
func (s *sending) done() {
	s.sent()
	s.mu.Lock()
	s.rewind = nil
	s.mu.Unlock()
}

func (s *sending) getBody() (io.ReadCloser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rewind == nil {
		return nil, errBodySent
	}
	return s.rewind()
}

type placing struct {
	base   http.RoundTripper
	place  func(*http.Request, func(context.Context, string) (string, error)) (*http.Request, error)
	secret func(context.Context, string) (string, error)
}

func (t placing) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.place != nil {
		var err error
		if r, err = t.place(r, t.secret); err != nil {
			return nil, err
		}
	}
	return t.base.RoundTrip(r)
}

func proxy(transport http.RoundTripper) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Transport: transport,
		Rewrite:   func(*httputil.ProxyRequest) {},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) {
			log.Printf("upstream %s %s failed", r.Method, r.Host)
			http.Error(w, "the upstream request failed", http.StatusBadGateway)
		},
	}
}

func (h *Handler) parseRequest(r *http.Request, host string, port uint32) *Request {
	request := newRequest(r)
	if err := request.parse(h, r, host, port); err != nil {
		request.Invalid = strings.ToValidUTF8(err.Error(), "�")
	}
	return request
}

func newRequest(r *http.Request) *Request {
	return &Request{HTTP: &HTTPFacts{
		Method: strings.ToValidUTF8(r.Method, "�"), Host: strings.ToValidUTF8(r.Host, "�"),
		Path: strings.ToValidUTF8(r.URL.EscapedPath(), "�"),
	}}
}

func (request *Request) parse(h *Handler, r *http.Request, channel string, channelPort uint32) error {
	scheme, host, port, err := authority(r)
	if err != nil {
		return err
	}
	if channel != "" && (host != strings.ToLower(channel) || port != channelPort) {
		return fmt.Errorf("a channel to %s:%d cannot carry a request for %s:%d", channel, channelPort, host, port)
	}
	r.URL.Scheme, r.URL.Host = scheme, strings.TrimPrefix(origin(scheme, host, port), scheme+"://")
	r.Host = r.URL.Host
	return request.capture(h, r, nil)
}

// A JSON body already parsed is described from that tree, which must be what parsing the body gives.
func (request *Request) capture(h *Handler, r *http.Request, parsed any) error {
	if r.URL.Opaque != "" || r.URL.User != nil || r.URL.Fragment != "" || r.Host != r.URL.Host {
		return errors.New("invalid upstream request target")
	}
	scheme := r.URL.Scheme
	host, port, err := canonicalAuthority(scheme, r.URL.Host)
	if err != nil {
		return err
	}
	switch {
	case h.Claim(connector.Target{Host: host, Port: port}) < 0:
		return fmt.Errorf("this connection does not serve %s:%d", host, port)
	case !slices.Contains(methods, r.Method):
		return fmt.Errorf("method %s is refused", r.Method)
	case len(r.Trailer) > 0:
		return errors.New("trailers are refused")
	}
	upgrade, err := websocketUpgrade(r)
	if err != nil {
		return err
	}
	for _, token := range strings.FieldsFunc(strings.Join(r.Header.Values("Connection"), ","), func(c rune) bool { return c == ',' || c == ' ' }) {
		if !strings.EqualFold(token, "keep-alive") && !strings.EqualFold(token, "close") && !(upgrade && strings.EqualFold(token, "upgrade")) {
			return fmt.Errorf("Connection: %s is refused", token)
		}
	}
	for _, name := range methodOverrides {
		if r.Header[name] != nil {
			return fmt.Errorf("%s is refused", name)
		}
	}
	if err := canonicalPath(r.URL); err != nil {
		return err
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || !validText(query) || !validText(r.Header) {
		return errors.New("the query or headers are not valid UTF-8 text")
	}
	origin := origin(scheme, host, port)
	r.URL.Scheme, r.URL.Host, r.URL.RawPath, r.URL.RawQuery = scheme, strings.TrimPrefix(origin, scheme+"://"), "", encodeQuery(query)
	r.Host = r.URL.Host
	layer := &HTTPFacts{WebSocket: upgrade, Method: r.Method, Origin: origin, Host: host, Path: r.URL.Path, Query: query, Headers: r.Header.Clone()}
	request.HTTP = layer
	if err := inspect(r, layer, h.MaxBody, h.ParseLimit, h.filterPaths(r), parsed); err != nil {
		return err
	}
	if upgrade && layer.BodyKind != bodyNone {
		return errors.New("WebSocket handshakes cannot carry a body")
	}
	var credentials []string
	layer.Secrets, credentials, request.place, err = h.slots.Bind(r, origin, h.Placeholder)
	if err != nil {
		return err
	}
	for _, key := range credentials {
		delete(query, key)
	}
	request.answer = h.slots.Answer(r, origin, layer.Form, h.Placeholder)
	for name, values := range r.Header {
		if len(values) == 1 && strings.HasPrefix(values[0], "{") {
			if v, err := decodeJSON([]byte(values[0])); err == nil {
				if layer.HeaderJSON == nil {
					layer.HeaderJSON = map[string]any{}
				}
				layer.HeaderJSON[name] = v
			}
		}
	}
	request.GraphQL, request.gqlErr = graphql(layer.Body, query)
	return nil
}

func authority(r *http.Request) (scheme, host string, port uint32, err error) {
	if r.URL.Host != "" || r.URL.Opaque != "" {
		return "", "", 0, errors.New("only origin-form request targets are accepted")
	}
	scheme = "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host, port, err = canonicalAuthority(scheme, r.Host)
	if err == nil && r.TLS != nil && r.TLS.ServerName != "" && !strings.EqualFold(r.TLS.ServerName, host) {
		err = fmt.Errorf("TLS server name %s differs from host %s", r.TLS.ServerName, host)
	}
	return
}

func canonicalAuthority(scheme, authority string) (string, uint32, error) {
	port := uint32(httpPort)
	if scheme == "https" {
		port = httpsPort
	} else if scheme != "http" {
		return "", 0, errors.New("only HTTP and HTTPS request targets are accepted")
	}
	u := url.URL{Host: authority}
	host := strings.ToLower(u.Hostname())
	spelled := host
	if strings.Contains(host, ":") {
		spelled = "[" + host + "]"
	}
	if text := u.Port(); text != "" {
		n, err := strconv.ParseUint(text, 10, 16)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != text {
			return "", 0, fmt.Errorf("invalid port in %q", authority)
		}
		port, spelled = uint32(n), spelled+":"+text
	}
	switch {
	case host == "" || strings.Trim(host, HostChars) != "" || !strings.EqualFold(authority, spelled):
		return "", 0, fmt.Errorf("noncanonical host %q", authority)
	case (scheme == "http") != (port == httpPort):
		return "", 0, fmt.Errorf("%s cannot use port %d", scheme, port)
	}
	return host, port, nil
}

func origin(scheme, host string, port uint32) string {
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if (scheme == "https" && port != httpsPort) || (scheme == "http" && port != httpPort) {
		host += ":" + strconv.Itoa(int(port))
	}
	return scheme + "://" + host
}

func canonicalPath(u *url.URL) error {
	if !strings.HasPrefix(u.Path, "/") || !utf8.ValidString(u.Path) || strings.ContainsAny(u.Path, "\\%\x00") {
		return errNoncanonicalPath
	}
	for _, segment := range strings.Split(u.Path[1:], "/") {
		if segment == "." || segment == ".." {
			return errNoncanonicalPath
		}
	}
	return nil
}

func validText(values map[string][]string) bool {
	for key, entries := range values {
		if !utf8.ValidString(key) {
			return false
		}
		for _, entry := range entries {
			if !utf8.ValidString(entry) {
				return false
			}
		}
	}
	return true
}

func encodeQuery(q url.Values) string {
	return strings.ReplaceAll(q.Encode(), "+", "%20")
}

func inspect(r *http.Request, layer *HTTPFacts, limit, parseLimit int64, paths *bodyPaths, parsed any) error {
	if paths == nil {
		limit = parseLimit
	}
	body, err := readBody(r, limit+1)
	if err != nil {
		return err
	}
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), r.Body))
	whole := int64(len(body)) <= parseLimit
	if whole {
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	}
	layer.BodyKind = bodyOpaque
	types := r.Header.Values("Content-Type")
	switch {
	case len(body) == 0:
		layer.BodyKind = bodyNone
		return nil
	case len(r.Header.Values("Content-Encoding")) == 0 && slices.Equal(types, []string{gitPushMediaType}):
		layer.Body = map[string]any{"branches": pushedBranches(body)}
		return nil
	case int64(len(body)) > limit || len(r.Header.Values("Content-Encoding")) > 0 || len(types) != 1 || !utf8.Valid(body):
		return nil
	}
	mediaType, params, err := mime.ParseMediaType(types[0])
	if err != nil || (params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) {
		return nil
	}
	switch {
	case jsonMediaType(mediaType) && parsed != nil:
		layer.Body, layer.BodyKind = parsed, BodyJSON
	case jsonMediaType(mediaType) && whole:
		if layer.Body, err = decodeJSON(body); err == nil {
			layer.BodyKind = BodyJSON
		}
	case jsonMediaType(mediaType):
		if layer.Body, err = filterJSON(body, paths, parseLimit); err == nil {
			layer.BodyKind, layer.BodyDigest = BodyJSON, fmt.Sprintf("sha256:%x", sha256.Sum256(body))
		}
	case mediaType == "application/x-www-form-urlencoded" && whole:
		form, err := url.ParseQuery(string(body))
		if err == nil {
			seen := map[string]bool{}
			for key, values := range form {
				name := strings.Map(fold, key)
				if len(values) != 1 || seen[name] || !utf8.ValidString(key) || !utf8.ValidString(values[0]) {
					return nil
				}
				seen[name] = true
			}
			layer.Form, layer.BodyKind = form, bodyForm
		}
	}
	return nil
}

// pushedBranches names the branches a push's commands update, or only an unnamed one where it cannot read every command exactly.
func pushedBranches(body []byte) []any {
	branches := []any{}
	for len(body) >= pktLineLengthDigits {
		n, err := strconv.ParseUint(string(body[:pktLineLengthDigits]), 16, 16)
		if err == nil && n == 0 {
			return branches
		}
		if err != nil || n < pktLineLengthDigits || n > uint64(len(body)) {
			break
		}
		line, _, _ := strings.Cut(strings.TrimSuffix(string(body[pktLineLengthDigits:n]), "\n"), "\x00")
		body = body[n:]
		switch command := strings.SplitN(line, " ", 3); {
		case command[0] == "shallow":
		case len(command) != 3 || !objectID.MatchString(command[0]) || !objectID.MatchString(command[1]) || !strings.HasPrefix(command[2], "refs/"):
			return []any{""}
		case strings.HasPrefix(command[2], gitBranchRefs):
			branches = append(branches, strings.TrimPrefix(command[2], gitBranchRefs))
		}
	}
	return []any{""}
}

func readBody(r *http.Request, limit int64) ([]byte, error) {
	if r.ContentLength < 0 {
		return io.ReadAll(io.LimitReader(r.Body, limit))
	}
	body := make([]byte, min(r.ContentLength, limit))
	_, err := io.ReadFull(r.Body, body)
	return body, err
}

var (
	errAmbiguousJSON = errors.New("ambiguous JSON")
	errBodySent      = errors.New("the request body was already sent")
)

// Decoding rejects invalid text and repeated names; names that differ only in case are ambiguous too.
func decodeJSON(body []byte) (any, error) {
	var v any
	if facts.DecodeNumbers(body, &v) != nil || !unique(v) {
		return nil, errAmbiguousJSON
	}
	return v, nil
}

func fold(r rune) rune {
	least := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		least = min(least, f)
	}
	return least
}

func unique(v any) bool {
	switch v := v.(type) {
	case map[string]any:
		seen := make(map[string]bool, len(v))
		for key, value := range v {
			name := strings.Map(fold, key)
			if seen[name] || !unique(value) {
				return false
			}
			seen[name] = true
		}
	case []any:
		return !slices.ContainsFunc(v, func(value any) bool { return !unique(value) })
	}
	return true
}
