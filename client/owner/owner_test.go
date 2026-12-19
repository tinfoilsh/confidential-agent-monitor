package owner

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestToken(t *testing.T) {
	random := "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	for key, want := range map[string]string{
		"correct horse battery staple":        "Y29ycmVjdCBob3JzZSBiYXR0ZXJ5IHN0YXBsZQ==",
		"  padded passphrase with spaces  \n": "ICBwYWRkZWQgcGFzc3BocmFzZSB3aXRoIHNwYWNlcyAgCg==",
		random:                                random,
		random + "\n":                         random,
		`{"version": 1, "key": "c2l4dGVlbiBieXRlIGtleQ=="}`: "c2l4dGVlbiBieXRlIGtleQ==",
		`{"version": 1} padding to be long enough`:          "eyJ2ZXJzaW9uIjogMX0gcGFkZGluZyB0byBiZSBsb25nIGVub3VnaA==",
		"12345678901234567890":                              "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA=",
	} {
		if got, err := Token(key); err != nil || got != want {
			t.Errorf("Token(%q) = %q, %v; want %q", key, got, err, want)
		}
	}
	for key, want := range map[string]string{
		`{"version": 2, "key": "x"}`:              "owner signing requires an attested client",
		`{"version": 1, "key": "not base64!"}`:    "invalid owner key record",
		`{"version": 3, "key": "` + random + `"}`: "invalid owner key record",
		`{"version": 1, "key": null}`:             "invalid owner key record",
		`{"version": 1, "key": ""}`:               "between 16 and 4096",
		"short":                                   "between 16 and 4096",
	} {
		if _, err := Token(key); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Token(%q) = %v; want an error with %q", key, err, want)
		}
	}
}

func TestIdentityName(t *testing.T) {
	for _, c := range [][3]string{
		{"Jules-MacBook.local", "ssh-ed25519 AAAAC3Nza comment", "jules-macbook-be848dda"},
		{"...", "ssh-ed25519 AAAA", "local-9de8a231"},
		{strings.Repeat("a", 60) + ".x", "ssh-rsa BBBB c d", strings.Repeat("a", 40) + "-9117d0b1"},
	} {
		if got := IdentityName(c[0], c[1]); got != c[2] {
			t.Errorf("IdentityName(%q, %q) = %q; want %q", c[0], c[1], got, c[2])
		}
	}
}

func TestIdentityNameIsOfTheKeyAndNotItsOptions(t *testing.T) {
	if plain, restricted := IdentityName("host", testKey), IdentityName("host", `from="10.0.0.1" `+testKey+" comment"); plain != restricted {
		t.Errorf("the same key gave %s and %s", plain, restricted)
	}
}

func TestOwnerURLMustBeSafe(t *testing.T) {
	for address, ok := range map[string]bool{
		"https://perimeter.example":      true,
		"http://127.0.0.1:8081":          true,
		"http://localhost:8080/api":      true,
		"http://[::1]:8080":              true,
		"http://perimeter.example":       false,
		"https://user:pass@example.com":  false,
		"https://example.com/?key=value": false,
		"http://127.0.0.1:8081?":         false,
		"ftp://127.0.0.1":                false,
		"":                               false,
	} {
		if _, err := WithSession(address, "session"); (err == nil) != ok {
			t.Errorf("WithSession(%q) = %v; want ok=%v", address, err, ok)
		}
	}
}

// api answers as the owner API does, recording what it was asked.
type api struct {
	mu      sync.Mutex
	calls   []string
	answers []map[string]any
}

func (a *api) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, r.Method+" "+r.URL.RequestURI())
	switch r.Method + " " + r.URL.Path {
	case "GET /":
		io.WriteString(w, `{"generation": 7, "revision": 3, "host_key": "ssh-ed25519 AAAA", "config": {"identities": {"laptop": {"key": "`+testKey+` laptop"}}, "connections": {"github": {"preset": "github", "http": {}}}}}`)
	case "GET /requests":
		io.WriteString(w, `[{"id": "B", "state": "allowed", "time": "2026-12-19T01:02:03Z", "summary": true, "facts": {"principal": {"name": "work"}, "connection": "github", "operation": {"id": "repos.get"}, "title": ""}},
			{"id": "A", "state": "pending", "time": "2026-12-19T01:00:00Z", "facts": {"principal": {"name": "work"}, "connection": "", "operation": null, "title": "Push to main"}}]`)
	case "GET /requests/A":
		io.WriteString(w, `{"id": "A", "state": "pending", "time": "2026-12-19T01:00:00Z", "facts": {}, "decision": {"gaps": [{"id": "write", "message": "writes"}, {"id": "unknown", "message": "unlisted"}]}}`)
	case "GET /policy":
		io.WriteString(w, `{"source": "[identities]\n", "revision": 3}`)
	case "POST /requests/A", "POST /policy/edits", "POST /unlock":
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		a.answers = append(a.answers, body)
		io.WriteString(w, `{"generation": 8}`)
	default:
		http.Error(w, "no such route\n", http.StatusNotFound)
	}
}

const testKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPLqxS1XBkkBvJMfdcZ9Qr46OuFJ6sG6ZJqK0yX9D0sX"

func TestCallsOverHTTP(t *testing.T) {
	handler := &api{}
	var header http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header = r.Header.Clone()
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	ctx := context.Background()

	caller, err := WithKey(server.URL+"/", "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	owner := API{caller}
	view, err := owner.View(ctx)
	if err != nil || view.Generation != 7 || view.IdentityOf(testKey+" another comment") != "laptop" || view.IdentityOf("ssh-ed25519 AAAA") != "" {
		t.Fatalf("view = %+v, %v", view, err)
	}
	if got := header.Get("Authorization"); got != "Bearer Y29ycmVjdCBob3JzZSBiYXR0ZXJ5IHN0YXBsZQ==" {
		t.Errorf("Authorization = %q", got)
	}
	if _, has := view.Config.Connections["github"]["http"]; !has {
		t.Errorf("connections = %v", view.Config.Connections)
	}

	records, err := owner.Requests(ctx)
	if err != nil || len(records) != 2 || records[1].Facts.Title != "Push to main" || records[0].Facts.Operation.ID != "repos.get" {
		t.Fatalf("requests = %+v, %v", records, err)
	}
	if !strings.Contains(string(records[0].Raw), `"summary": true`) {
		t.Errorf("a record's raw form lost a field: %s", records[0].Raw)
	}

	if err := owner.Answer(ctx, "A", Save, 15); err != nil {
		t.Fatal(err)
	}
	if err := owner.Answer(ctx, "A", Deny, 0); err != nil {
		t.Fatal(err)
	}
	allowed, denied := handler.answers[0], handler.answers[1]
	if allowed["decision"] != "save" || allowed["minutes"] != float64(15) || allowed["revision"] != float64(3) || len(allowed["gaps"].([]any)) != 2 {
		t.Errorf("approval = %v", allowed)
	}
	// A denial waives nothing, and is sent as an empty list rather than null.
	if gaps, ok := denied["gaps"].([]any); !ok || len(gaps) != 0 || denied["decision"] != "deny" {
		t.Errorf("denial = %v", denied)
	}

	if _, err := owner.Edit(ctx, Change{Path: []string{"identities", "laptop"}, Value: map[string]any{"key": testKey}}, Change{Path: []string{"identities", "old"}, Delete: true}); err != nil {
		t.Fatal(err)
	}
	changes := handler.answers[2]["changes"].([]any)
	if _, has := changes[0].(map[string]any)["delete"]; has || changes[1].(map[string]any)["delete"] != true {
		t.Errorf("changes = %v", changes)
	}

	var status *StatusError
	if _, err := owner.Request(ctx, "missing"); !errors.As(err, &status) || status.Status != 404 || err.Error() != "owner API returned HTTP 404: no such route" {
		t.Errorf("a missing request = %v", err)
	}

	session, err := WithSession(server.URL, "panel-session")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (API{session}).View(ctx); err != nil || header.Get(sessionHeader) != "panel-session" || header.Get("Authorization") != "" {
		t.Errorf("session call: %v, headers %v", err, header)
	}
}

// generations is a device's saved generation.
type generations struct {
	mu    sync.Mutex
	saved uint64
	fail  bool
}

func (g *generations) Generation() (uint64, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.saved, nil
}

func (g *generations) Advance(generation uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.fail {
		return errors.New("disk full")
	}
	g.saved = max(g.saved, generation)
	return nil
}

// held is a handler that gets each owner channel before the Perimeter has answered that it opens.
type held chan ssh.NewChannel

func (held) ServeHTTP(http.ResponseWriter, *http.Request) {}

// perimeter serves owner channels as the Perimeter does: it refuses a client that has seen a newer state, and has
// the client save its generation before each answer.
func perimeter(t *testing.T, generation uint64, handler http.Handler) (address string, hostKey ssh.PublicKey, owner ssh.Signer) {
	t.Helper()
	_, hostPrivate, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewSignerFromKey(hostPrivate)
	_, ownerPrivate, _ := ed25519.GenerateKey(rand.Reader)
	owner, _ = ssh.NewSignerFromKey(ownerPrivate)
	config := &ssh.ServerConfig{PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if conn.User() != "owner" || string(key.Marshal()) != string(owner.PublicKey().Marshal()) {
			return nil, errors.New("not the owner")
		}
		return nil, nil
	}}
	config.AddHostKey(host)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				server, channels, requests, err := ssh.NewServerConn(conn, config)
				if err != nil {
					return
				}
				defer server.Close()
				go ssh.DiscardRequests(requests)
				for incoming := range channels {
					if unanswered, holds := handler.(held); holds {
						unanswered <- incoming
						continue
					}
					var options channelOptions
					if incoming.ChannelType() != sshChannel || ssh.Unmarshal(incoming.ExtraData(), &options) != nil {
						incoming.Reject(ssh.Prohibited, "owner connections only serve the owner UI and API")
						continue
					}
					if generation < options.Generation {
						incoming.Reject(ssh.Prohibited, "stale generation")
						continue
					}
					ch, requests, _ := incoming.Accept()
					go ssh.DiscardRequests(requests)
					go func() {
						defer ch.Close()
						request, err := http.ReadRequest(bufio.NewReader(ch))
						if err != nil {
							return
						}
						recorder := httptest.NewRecorder()
						switch saved, err := ch.SendRequest(sshGenerationRequest, true, ssh.Marshal(struct{ Generation uint64 }{generation})); {
						case err != nil || !saved:
							http.Error(recorder, "owner CLI did not save the generation", http.StatusInternalServerError)
						case request.Host != options.Host || request.Header.Get(sessionHeader) != options.Token || !strings.HasPrefix(request.URL.Path, "/api/"):
							http.Error(recorder, "local panel session required", http.StatusUnauthorized)
						default:
							request.URL.Path = strings.TrimPrefix(request.URL.Path, "/api")
							handler.ServeHTTP(recorder, request)
						}
						recorder.Result().Write(ch)
					}()
				}
			}()
		}
	}()
	return listener.Addr().String(), host.PublicKey(), owner
}

func dial(t *testing.T, address string, hostKey ssh.PublicKey, signer ssh.Signer) (*ssh.Client, error) {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	client, err := Connect(conn, "perimeter.example", hostKey, signer, "owner")
	if err == nil {
		t.Cleanup(func() { client.Close() })
	}
	return client, err
}

func TestCallsOverTheOwnerChannel(t *testing.T) {
	handler := &api{}
	address, hostKey, signer := perimeter(t, 7, handler)
	client, err := dial(t, address, hostKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	saved := &generations{saved: 5}
	owner := API{OverSSH(client, saved)}
	ctx := context.Background()

	view, err := owner.View(ctx)
	if err != nil || view.Revision != 3 {
		t.Fatalf("view = %+v, %v", view, err)
	}
	if saved.saved != 7 {
		t.Errorf("the generation the Perimeter reported was not saved: %d", saved.saved)
	}
	if _, err := owner.Unlock(ctx, 7); err != nil || handler.answers[0]["generation"] != float64(7) {
		t.Errorf("unlock: %v, %v", err, handler.answers)
	}
	var status *StatusError
	if _, err := owner.Request(ctx, "missing"); !errors.As(err, &status) || status.Status != 404 {
		t.Errorf("a missing request = %v", err)
	}

	// A device that has seen a newer state than the Perimeter serves gets no channel.
	if _, err := (API{OverSSH(client, &generations{saved: 8})}).View(ctx); err == nil || !strings.Contains(err.Error(), "stale generation") {
		t.Errorf("an older state was accepted: %v", err)
	}
	// A generation that cannot be saved must not be acknowledged, so the Perimeter does not answer.
	if _, err := (API{OverSSH(client, &generations{fail: true})}).View(ctx); err == nil {
		t.Error("the call succeeded without saving the generation")
	}
}

func TestConnectAcceptsOnlyTheVerifiedHostKey(t *testing.T) {
	address, hostKey, signer := perimeter(t, 1, &api{})
	_, otherPrivate, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ssh.NewSignerFromKey(otherPrivate)
	if _, err := dial(t, address, other.PublicKey(), signer); err == nil {
		t.Fatal("connected to a host key other than the verified one")
	}
	if _, err := dial(t, address, hostKey, signer); err != nil {
		t.Fatal(err)
	}
	if !SameHostKey(string(ssh.MarshalAuthorizedKey(hostKey)), hostKey) || SameHostKey(string(ssh.MarshalAuthorizedKey(other.PublicKey())), hostKey) || SameHostKey("", hostKey) {
		t.Error("SameHostKey compares keys wrongly")
	}
}

func TestACanceledCallEnds(t *testing.T) {
	stuck := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { time.Sleep(time.Minute) })
	address, hostKey, signer := perimeter(t, 1, stuck)
	client, err := dial(t, address, hostKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := (API{OverSSH(client, &generations{})}).View(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Error("the call outlived its context")
	}
}

func TestACallCanceledWhileItsChannelOpensEnds(t *testing.T) {
	unanswered := make(held, 1)
	address, hostKey, signer := perimeter(t, 1, unanswered)
	client, err := dial(t, address, hostKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := (API{OverSSH(client, &generations{})}).View(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Error("the call outlived its context")
	}

	// The channel opens after all, and is closed since no call is left to use it.
	late, requests, err := (<-unanswered).Accept()
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(requests)
	closed := make(chan error, 1)
	go func() {
		_, err := late.Read(make([]byte, 1))
		closed <- err
	}()
	select {
	case err := <-closed:
		if err != io.EOF {
			t.Errorf("the channel that opened late ended with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("the channel that opened late stayed open")
	}

	if _, err := (API{OverSSH(client, &generations{})}).View(ctx); !errors.Is(err, context.DeadlineExceeded) || len(unanswered) != 0 {
		t.Errorf("a call with an ended context = %v, with %d channels asked for", err, len(unanswered))
	}
}

func TestForwardPanel(t *testing.T) {
	address, hostKey, signer := perimeter(t, 2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "panel "+r.URL.Path)
	}))
	client, err := dial(t, address, hostKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	token := NewToken()
	go func() { done <- ForwardPanel(ctx, client, &generations{}, listener, token) }()

	request, _ := http.NewRequest("GET", "http://"+listener.Addr().String()+"/api/requests", nil)
	request.Header.Set(sessionHeader, token)
	response, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if string(body) != "panel /requests" {
		t.Errorf("body = %q", body)
	}
	stop()
	if err := <-done; err != nil {
		t.Errorf("ForwardPanel = %v", err)
	}

	elsewhere, err := net.Listen("unix", filepath.Join(t.TempDir(), "panel"))
	if err != nil {
		t.Fatal(err)
	}
	defer elsewhere.Close()
	if err := ForwardPanel(context.Background(), client, &generations{}, elsewhere, token); err == nil || !strings.Contains(err.Error(), "127.0.0.1") {
		t.Errorf("a panel that the Perimeter would refuse = %v", err)
	}
}
