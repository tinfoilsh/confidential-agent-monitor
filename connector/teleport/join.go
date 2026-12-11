package teleport

import (
	"cmp"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync/atomic"
	"unicode/utf8"

	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"google.golang.org/protobuf/encoding/protowire"
)

const (
	joinPath     = "/teleport.join.v1.JoinService/Join"
	maxMessage   = 64 << 10
	roleInstance = "Instance"
	methodToken  = "token"
)

// JoinRequest payloads, ClientInit and TokenInit fields from teleport.join.v1.
const (
	requestClientInit = 1
	requestTokenInit  = 2
	requestGivingUp   = 6

	initJoinMethod     = 1
	initTokenName      = 2
	initSystemRole     = 3
	initForwarded      = 4
	initHostName       = 6
	tokenClientParams  = 1
	tokenSecret        = 2
	paramsHostParams   = 1
	hostParamsHostName = 2
)

var (
	grpcTypes        = []string{"application/grpc", "application/grpc+proto"}
	forwardedHeaders = []string{"User-Agent", "Grpc-Timeout"}
	errRefused       = errors.New("teleport join refused")
)

func (t *Teleport) join(ctx context.Context, conn net.Conn, h Host, gate connector.Gate) {
	server, ok := t.terminate(ctx, conn, h, alpnH2)
	if !ok {
		return
	}
	var protocols http.Protocols
	protocols.SetHTTP2(true)
	var started atomic.Bool
	t.serve(ctx, server, protocols, func(w http.ResponseWriter, r *http.Request, refuse func()) {
		if started.Swap(true) || t.relayJoin(w, r, h, gate) != nil {
			refuse()
		}
	})
}

func (t *Teleport) relayJoin(w http.ResponseWriter, r *http.Request, h Host, gate connector.Gate) error {
	if r.Method != http.MethodPost || r.URL.Path != joinPath || r.URL.RawQuery != "" || !slices.Contains(grpcTypes, r.Header.Get("Content-Type")) ||
		cmp.Or(r.Header.Get("Grpc-Encoding"), "identity") != "identity" {
		return errRefused
	}
	first, err := readMessage(r.Body)
	if err != nil {
		return cmp.Or(err, errRefused)
	}
	node, init, err := checkClientInit(first, h.Placeholder)
	if err != nil {
		return err
	}
	ctx := r.Context()
	if err := gate(ctx, capture(&TeleportFacts{Kind: KindJoin, Proxy: t.Address(), Node: node, Role: roleInstance})); err != nil {
		return err
	}
	token, err := h.Token(ctx)
	if err != nil || token == "" {
		return errRefused
	}
	first = encodeClientInit(init, token)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	body, send := io.Pipe()
	defer body.Close()
	go func() {
		err := relayMessages(send, r.Body, first, node)
		if err != nil {
			cancel()
		}
		send.CloseWithError(err)
	}()
	req := &http.Request{Method: http.MethodPost, URL: &url.URL{Scheme: "https", Host: t.Address(), Path: joinPath}, Host: t.Address(),
		Header: http.Header{"Content-Type": {"application/grpc"}, "Te": {"trailers"}}, Body: body, ContentLength: -1}
	for _, name := range forwardedHeaders {
		if values := r.Header.Values(name); len(values) > 0 {
			req.Header[name] = values
		}
	}
	transport := t.grpcTransport(h)
	defer transport.CloseIdleConnections()
	resp, err := transport.RoundTrip(req.WithContext(ctx))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	maps.Copy(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	flusher := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if _, err := w.Write(buf[:n]); err != nil {
				return err
			}
			if err := flusher.Flush(); err != nil {
				return err
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	for name, values := range resp.Trailer {
		w.Header()[http.TrailerPrefix+name] = values
	}
	return nil
}

func (t *Teleport) grpcTransport(h Host) *http.Transport {
	var protocols http.Protocols
	protocols.SetHTTP2(true)
	return &http.Transport{Protocols: &protocols, ForceAttemptHTTP2: true, DisableCompression: true, DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		raw, err := h.Dial(ctx, "tcp", t.Address())
		if err != nil {
			return nil, err
		}
		conn := tls.Client(raw, &tls.Config{ServerName: t.host, NextProtos: []string{alpnGRPC, alpnH2}})
		if err := conn.HandshakeContext(ctx); err != nil || conn.ConnectionState().NegotiatedProtocol != alpnH2 {
			raw.Close()
			return nil, cmp.Or(err, errRefused)
		}
		return conn, nil
	}}
}

func relayMessages(w io.Writer, r io.Reader, first []byte, node string) error {
	if _, err := w.Write(frame(first)); err != nil {
		return err
	}
	for {
		msg, err := readMessage(r)
		if err == io.EOF {
			return nil
		}
		if err == nil {
			err = checkLater(msg, node)
		}
		if err == nil {
			_, err = w.Write(frame(msg))
		}
		if err != nil {
			return err
		}
	}
}

// io.EOF means the client half-closed between messages.
func readMessage(r io.Reader) ([]byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(head[1:])
	if head[0] != 0 || n > maxMessage {
		return nil, errRefused
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, errRefused
	}
	return msg, nil
}

func frame(msg []byte) []byte {
	return append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(msg))), msg...)
}

type field struct {
	num    protowire.Number
	typ    protowire.Type
	value  []byte
	varint uint64
}

func fields(b []byte) ([]field, error) {
	var out []field
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, errRefused
		}
		b = b[n:]
		f := field{num: num, typ: typ}
		switch typ {
		case protowire.BytesType:
			f.value, n = protowire.ConsumeBytes(b)
		case protowire.VarintType:
			f.varint, n = protowire.ConsumeVarint(b)
		default:
			n = -1
		}
		if n < 0 {
			return nil, errRefused
		}
		b = b[n:]
		out = append(out, f)
	}
	return out, nil
}

func uniqueFields(b []byte, allowed ...protowire.Number) ([]field, error) {
	fs, err := fields(b)
	seen := map[protowire.Number]bool{}
	for _, f := range fs {
		if seen[f.num] || !slices.Contains(allowed, f.num) {
			return nil, errRefused
		}
		seen[f.num] = true
	}
	return fs, err
}

func payload(b []byte, allowed ...protowire.Number) (field, error) {
	fs, err := fields(b)
	if err != nil || len(fs) != 1 || fs[0].typ != protowire.BytesType || !slices.Contains(allowed, fs[0].num) {
		return field{}, errRefused
	}
	return fs[0], nil
}

func checkClientInit(msg []byte, placeholder string) (string, []field, error) {
	request, err := payload(msg, requestClientInit)
	if err != nil {
		return "", nil, err
	}
	init, err := uniqueFields(request.value, initJoinMethod, initTokenName, initSystemRole, initForwarded, initHostName)
	if err != nil {
		return "", nil, err
	}
	var node string
	var named, role bool
	for _, f := range init {
		text := f.typ == protowire.BytesType
		var ok bool
		switch f.num {
		case initJoinMethod:
			ok = text && string(f.value) == methodToken
		case initTokenName:
			ok = text && placeholder != "" && subtle.ConstantTimeCompare(f.value, []byte(placeholder)) == 1
			named = ok
		case initSystemRole:
			ok = text && string(f.value) == roleInstance
			role = ok
		case initForwarded:
			ok = f.typ == protowire.VarintType && f.varint == 0
		case initHostName:
			ok = text && len(f.value) > 0 && utf8.Valid(f.value)
			node = string(f.value)
		}
		if !ok {
			return "", nil, errRefused
		}
	}
	if !named || !role {
		return "", nil, errRefused
	}
	return node, init, nil
}

func encodeClientInit(init []field, token string) []byte {
	var b []byte
	for _, f := range init {
		b = protowire.AppendTag(b, f.num, f.typ)
		switch {
		case f.num == initTokenName:
			b = protowire.AppendString(b, token)
		case f.typ == protowire.BytesType:
			b = protowire.AppendBytes(b, f.value)
		default:
			b = protowire.AppendVarint(b, f.varint)
		}
	}
	return protowire.AppendBytes(protowire.AppendTag(nil, requestClientInit, protowire.BytesType), b)
}

func checkLater(msg []byte, node string) error {
	request, err := payload(msg, requestTokenInit, requestGivingUp)
	if err != nil || request.num == requestGivingUp {
		return err
	}
	init, err := uniqueFields(request.value, tokenClientParams, tokenSecret)
	if err != nil {
		return err
	}
	var host []byte
	for _, f := range init {
		if f.typ != protowire.BytesType || f.num == tokenSecret && len(f.value) != 0 {
			return errRefused
		}
		if f.num == tokenClientParams {
			host = f.value
		}
	}
	if node == "" {
		return nil
	}
	params, err := payload(host, paramsHostParams)
	if err != nil {
		return err
	}
	hostParams, err := fields(params.value)
	if err != nil {
		return err
	}
	var names []string
	for _, f := range hostParams {
		if f.num == hostParamsHostName {
			if f.typ != protowire.BytesType {
				return errRefused
			}
			names = append(names, string(f.value))
		}
	}
	if !slices.Equal(names, []string{node}) {
		return errRefused
	}
	return nil
}
