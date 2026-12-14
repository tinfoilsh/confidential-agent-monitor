package noisetransport

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"filippo.io/edwards25519"
	"github.com/coder/websocket"
	"github.com/flynn/noise"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/ssh"
)

const (
	FrameBytes   = noise.MaxMsgLen - 1 - chacha20poly1305.Overhead
	frameMore    = 0
	frameLast    = 1
	signerPrefix = "ed25519:"
)

var (
	suite        = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)
	ErrMalformed = errors.New("malformed")
	errSignature = errors.New("invalid signature")
)

type Session struct {
	Conn       *websocket.Conn
	send, recv *noise.CipherState
	mu         sync.Mutex
}

type Config struct {
	Key           noise.DHKey
	Prologue      string
	Timeout       time.Duration
	AcceptOptions *websocket.AcceptOptions
}

type Call struct {
	ID         uint64 `json:"id"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	Generation uint64 `json:"generation"`
	Body       []byte `json:"body"`
	ETag       string `json:"etag,omitempty"`
}

type Reply struct {
	ID     uint64 `json:"id"`
	Status int    `json:"status"`
	Body   []byte `json:"body"`
	ETag   string `json:"etag,omitempty"`
}

func LoadKey(path string) (noise.DHKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return noise.DHKey{}, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return noise.DHKey{}, errors.New("session key is not a PEM private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	private, ok := parsed.(*ecdh.PrivateKey)
	if err != nil || !ok || private.Curve() != ecdh.X25519() {
		return noise.DHKey{}, errors.New("session key must be an X25519 private key")
	}
	return noise.DHKey{Private: private.Bytes(), Public: private.PublicKey().Bytes()}, nil
}

// ParseSigner reads one SSH public key in canonical authorized_keys form, or the "ed25519:" spelling older resources measure.
func ParseSigner(value string) (ssh.PublicKey, bool) {
	var key ssh.PublicKey
	if encoded, legacy := strings.CutPrefix(value, signerPrefix); legacy {
		raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(raw) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(raw) != encoded {
			return nil, false
		}
		key, _ = ssh.NewPublicKey(ed25519.PublicKey(raw))
	} else if parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(value)); err == nil && strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(parsed)), "\n") == value {
		key = parsed
	} else {
		return nil, false
	}
	if key.Type() == ssh.KeyAlgoED25519 {
		wire := key.Marshal()
		raw := wire[len(wire)-ed25519.PublicKeySize:]
		point, err := new(edwards25519.Point).SetBytes(raw)
		if err != nil || !bytes.Equal(point.Bytes(), raw) || new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 1 {
			return nil, false
		}
	}
	return key, true
}

func Signed(signer ssh.PublicKey, prefix string) func(channelBinding, first []byte) error {
	return func(binding, first []byte) error {
		var signed struct {
			Signature []byte `json:"signature"`
		}
		var signature ssh.Signature
		if json.Unmarshal(first, &signed) != nil || ssh.Unmarshal(signed.Signature, &signature) != nil {
			return ErrMalformed
		}
		if signer.Verify(append([]byte(prefix), binding...), &signature) != nil {
			return errSignature
		}
		return nil
	}
}

func Accept(w http.ResponseWriter, r *http.Request, c Config, verify func(channelBinding, first []byte) error) (*Session, []byte, error) {
	conn, err := websocket.Accept(w, r, c.AcceptOptions)
	if err != nil {
		return nil, nil, err
	}
	conn.SetReadLimit(noise.MaxMsgLen)
	ctx, cancel := context.WithTimeout(r.Context(), c.Timeout)
	defer cancel()
	hs, err := noise.NewHandshakeState(noise.Config{CipherSuite: suite, Pattern: noise.HandshakeNK, Prologue: []byte(c.Prologue), StaticKeypair: c.Key})
	s := &Session{Conn: conn}
	var message []byte
	if err == nil {
		_, message, err = conn.Read(ctx)
	}
	if err == nil {
		_, _, _, err = hs.ReadMessage(nil, message)
	}
	if err == nil {
		message, s.recv, s.send, err = hs.WriteMessage(nil, nil)
	}
	if err == nil {
		err = conn.Write(ctx, websocket.MessageBinary, message)
	}
	if err == nil {
		message, err = s.Read(ctx, FrameBytes)
	}
	if err != nil {
		err = ErrMalformed
	} else {
		err = verify(hs.ChannelBinding(), message)
	}
	if err != nil {
		conn.Close(websocket.StatusPolicyViolation, err.Error())
		return nil, nil, err
	}
	return s, message, nil
}

func (s *Session) Read(ctx context.Context, limit int) ([]byte, error) {
	var message []byte
	for {
		_, frame, err := s.Conn.Read(ctx)
		if err == nil {
			frame, err = s.recv.Decrypt(nil, nil, frame)
		}
		if err == nil && (len(frame) == 0 || frame[0] > frameLast || len(message)+len(frame)-1 > limit) {
			err = ErrMalformed
		}
		if err != nil {
			return nil, err
		}
		message = append(message, frame[1:]...)
		if frame[0] == frameLast {
			return message, nil
		}
	}
}

func (s *Session) Write(ctx context.Context, message []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		n := min(len(message), FrameBytes)
		flag := byte(frameMore)
		if n == len(message) {
			flag = frameLast
		}
		frame, err := s.send.Encrypt(nil, nil, append([]byte{flag}, message[:n]...))
		if err == nil {
			err = s.Conn.Write(ctx, websocket.MessageBinary, frame)
		}
		if err != nil || flag == frameLast {
			return err
		}
		message = message[n:]
	}
}

func (s *Session) ServeRPC(ctx context.Context, limit, maxConcurrent int, serve func(context.Context, Call) Reply) {
	running := make(chan struct{}, maxConcurrent)
	for {
		var call Call
		message, err := s.Read(ctx, limit)
		if err == nil {
			err = json.Unmarshal(message, &call)
		}
		if err != nil {
			s.Conn.Close(websocket.StatusPolicyViolation, ErrMalformed.Error())
			return
		}
		running <- struct{}{}
		go func() {
			defer func() { <-running }()
			reply := serve(ctx, call)
			reply.ID = call.ID
			out, _ := json.Marshal(reply)
			s.Write(ctx, out)
		}()
	}
}
