package web

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/coder/websocket"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"github.com/tinfoilsh/confidential-agent-monitor/core/transport/netx"
)

const unlimitedRead = -1

func websocketUpgrade(r *http.Request) (bool, error) {
	if r.Header["Upgrade"] == nil {
		return false, nil
	}
	if len(r.Header.Values("Upgrade")) != 1 || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return false, errors.New("protocol upgrades other than WebSocket are refused")
	}
	key, err := base64.StdEncoding.DecodeString(r.Header.Get("Sec-WebSocket-Key"))
	if r.Method != http.MethodGet || r.ProtoMajor != 1 || r.ProtoMinor != 1 ||
		len(r.Header.Values("Sec-WebSocket-Key")) != 1 || err != nil || len(key) != 16 ||
		len(r.Header.Values("Sec-WebSocket-Version")) != 1 || r.Header.Get("Sec-WebSocket-Version") != "13" {
		return false, errors.New("invalid WebSocket handshake")
	}
	for _, token := range strings.Split(strings.Join(r.Header.Values("Connection"), ","), ",") {
		if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
			return true, nil
		}
	}
	return false, errors.New("WebSocket handshake requires Connection: Upgrade")
}

func (h Handler) serveWebSocket(ctx context.Context, conn net.Conn, w http.ResponseWriter, r *http.Request, handshake *Request, gate connector.Gate, transport http.RoundTripper) {
	stream := connector.NewStream(ctx, conn)
	defer stream.Close()
	ctx, end := context.Context(stream), stream.Close
	var protocols []string
	for _, protocol := range strings.Split(strings.Join(r.Header.Values("Sec-WebSocket-Protocol"), ","), ",") {
		if protocol = strings.TrimSpace(protocol); protocol != "" {
			protocols = append(protocols, protocol)
		}
	}
	upstream, response, err := websocket.Dial(ctx, r.URL.String(), &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: transport, CheckRedirect: netx.RefuseRedirects},
		HTTPHeader: websocketHeaders(r.Header), Subprotocols: protocols,
	})
	if response != nil {
		for name, values := range websocketHeaders(response.Header) {
			w.Header()[name] = values
		}
	}
	if err != nil {
		status := http.StatusBadGateway
		if response != nil && response.StatusCode >= 400 && response.StatusCode <= 599 {
			status = response.StatusCode
		}
		http.Error(w, "the upstream WebSocket handshake failed", status)
		return
	}
	defer upstream.CloseNow()
	var options websocket.AcceptOptions
	if protocol := upstream.Subprotocol(); protocol != "" {
		options.Subprotocols = []string{protocol}
	}
	client, err := websocket.Accept(w, r, &options)
	if err != nil {
		return
	}
	defer end()
	defer client.CloseNow()
	client.SetReadLimit(h.MaxBody)
	upstream.SetReadLimit(unlimitedRead)
	replies := make(chan struct{})
	defer func() { end(); <-replies }()
	go func() {
		defer close(replies)
		defer end()
		// Each message is its own operation, which ends once it is delivered.
		deliver := func(kind websocket.MessageType, reader io.Reader) error {
			op, done := context.WithCancel(ctx)
			defer done()
			if err := gate(op, facts.Capture((&WebSocketReceive{Origin: handshake.HTTP.Origin, Host: handshake.HTTP.Host, Path: handshake.HTTP.Path}).Describe(), nil)); err != nil {
				client.Close(websocket.StatusPolicyViolation, "delivery refused")
				return err
			}
			writer, err := client.Writer(ctx, kind)
			if err == nil {
				_, err = io.Copy(writer, reader)
			}
			if err == nil {
				err = writer.Close()
			}
			return err
		}
		for {
			kind, reader, err := upstream.Reader(ctx)
			if err != nil || deliver(kind, reader) != nil {
				return
			}
		}
	}()
	send := func(kind websocket.MessageType, body []byte) error {
		decided, err := h.budget(ctx, int64(len(body)))
		if err != nil {
			return err
		}
		request := websocketMessage(handshake, kind, body, h.MaxBody, h.ParseLimit)
		op, done := context.WithCancel(ctx)
		defer done()
		err = gate(op, facts.Capture(request.Describe(h.Setup)))
		decided()
		if err != nil {
			client.Close(websocket.StatusPolicyViolation, "request refused")
			return err
		}
		return upstream.Write(ctx, kind, body)
	}
	for {
		kind, body, err := client.Read(ctx)
		if err != nil || send(kind, body) != nil {
			return
		}
	}
}

type WebSocketReceive struct {
	Origin string `json:"origin"`
	Host   string `json:"host"`
	Path   string `json:"path"`
}

func (r *WebSocketReceive) Describe() facts.Observation {
	return facts.Observation{
		Operation:  &facts.Operation{ID: "websocket.receive", Action: "receive", Effects: []string{"read"}},
		Title:      "Receive WebSocket message from " + r.Host + r.Path,
		Parameters: map[string]any{"origin": r.Origin, "path": r.Path},
		Details:    Details{HTTP: &HTTPFacts{WebSocket: true, Origin: r.Origin, Host: r.Host, Path: r.Path, BodyKind: bodyOpaque}},
	}
}

func websocketHeaders(header http.Header) http.Header {
	header = header.Clone()
	for _, token := range strings.Split(strings.Join(header.Values("Connection"), ","), ",") {
		header.Del(strings.TrimSpace(token))
	}
	for _, name := range []string{"Connection", "Upgrade", "Keep-Alive", "Proxy-Connection", "Proxy-Authorization", "Proxy-Authenticate", "Te", "Trailer", "Transfer-Encoding", "Content-Length", "Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Accept", "Sec-WebSocket-Extensions", "Sec-WebSocket-Protocol"} {
		header.Del(name)
	}
	return header
}

// A text message too large to parse is opaque, as an HTTP body is.
func websocketMessage(handshake *Request, kind websocket.MessageType, body []byte, limit, parseLimit int64) *Request {
	layer := *handshake.HTTP
	layer.Body, layer.BodyKind = nil, bodyOpaque
	request := &Request{HTTP: &layer}
	if kind == websocket.MessageText && int64(len(body)) > parseLimit && int64(len(body)) <= limit {
		return request
	}
	layer.BodyKind = BodyJSON
	var err error
	if kind == websocket.MessageText && int64(len(body)) <= limit {
		layer.Body, err = decodeJSON(body)
	}
	if _, object := layer.Body.(map[string]any); err != nil || !object {
		layer.Body, layer.BodyKind = nil, bodyOpaque
		request.Invalid = fmt.Sprintf("WebSocket messages must be unambiguous JSON objects of at most %d MiB", limit>>20)
	}
	return request
}
