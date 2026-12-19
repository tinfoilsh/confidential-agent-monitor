package owner

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	sessionHeader    = "X-Tinfoil-Session"
	httpTimeout      = 30 * time.Second
	maxHTTPReplySize = 16 << 20

	// An owner key is this long when the Perimeter generated it, and a passphrase is within these lengths.
	randomKeyBytes = 32
	minKeyBytes    = 16
	maxKeyBytes    = 4096
	// A saved key record of this version holds the key itself; a later one only signs, which this client cannot.
	recordVersion  = 1
	signingVersion = 2
)

type httpCaller struct {
	base          *url.URL
	header, value string
	client        *http.Client
}

// WithKey calls the owner API at address as the holder of key, an owner key or passphrase.
func WithKey(address, key string) (Caller, error) {
	token, err := Token(key)
	if err != nil {
		return nil, err
	}
	return newHTTPCaller(address, "Authorization", "Bearer "+token)
}

// WithSession calls the owner API behind a local panel, such as the one tinfoil perimeter open serves.
func WithSession(address, session string) (Caller, error) {
	return newHTTPCaller(address, sessionHeader, session)
}

func newHTTPCaller(address, header, value string) (Caller, error) {
	base, err := url.Parse(address)
	if err != nil || base.User != nil || base.RawQuery != "" || base.ForceQuery || base.Fragment != "" || base.Hostname() == "" {
		return nil, errors.New("owner URL must be an HTTP(S) URL without credentials, query or fragment")
	}
	loopback := base.Hostname() == "localhost"
	if ip := net.ParseIP(base.Hostname()); ip != nil {
		loopback = ip.IsLoopback()
	}
	if base.Scheme != "https" && !(base.Scheme == "http" && loopback) {
		return nil, errors.New("use HTTPS for a remote owner API, or HTTP on loopback through a trusted tunnel")
	}
	// The owner API is reached directly: no proxy from the environment, and no redirect to follow.
	client := &http.Client{
		Timeout:       httpTimeout,
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &httpCaller{base, header, value, client}, nil
}

func (c *httpCaller) Call(ctx context.Context, method, path string, input, out any) error {
	var body io.Reader
	if input != nil {
		data, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.base.String(), "/")+path, body)
	if err != nil {
		return err
	}
	req.Header.Set(c.header, c.value)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPReplySize+1))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return &StatusError{resp.StatusCode, reply}
	}
	if len(reply) > maxHTTPReplySize {
		return errors.New("owner API response is too large")
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(reply, out)
}

// Token is the bearer token for an owner key as its holder wrote it: a passphrase, a random key in base64, or a
// saved key record.
func Token(key string) (string, error) {
	var record map[string]any
	if json.Unmarshal([]byte(key), &record) != nil {
		record = nil
	}
	var raw []byte
	version, versioned := record["version"]
	held, keyed := record["key"]
	switch {
	case version == float64(signingVersion):
		return "", errors.New("owner signing requires an attested client; use tinfoil perimeter open")
	case versioned && keyed:
		encoded, text := held.(string)
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if version != float64(recordVersion) || !text || strings.ContainsAny(encoded, "\r\n") || err != nil {
			return "", errors.New("invalid owner key record")
		}
		raw = decoded
	default:
		legacy := strings.TrimSpace(key)
		if decoded, err := base64.StdEncoding.DecodeString(legacy); err == nil && len(decoded) == randomKeyBytes && base64.StdEncoding.EncodeToString(decoded) == legacy {
			return legacy, nil
		}
		raw = []byte(key)
	}
	if len(raw) < minKeyBytes || len(raw) > maxKeyBytes {
		return "", fmt.Errorf("use an owner key or passphrase between %d and %d UTF-8 bytes", minKeyBytes, maxKeyBytes)
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}
