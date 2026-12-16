package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/flynn/noise"
	"github.com/rs/cors"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/config"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/connections"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/sandbox"
	"github.com/tinfoilsh/confidential-agent-monitor/core"
	"github.com/tinfoilsh/confidential-agent-monitor/core/certificates"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"github.com/tinfoilsh/confidential-agent-monitor/core/transport/netx"
	"github.com/tinfoilsh/confidential-agent-monitor/core/transport/noisetransport"
	"github.com/tinfoilsh/confidential-agent-monitor/core/transport/sshtransport"
	"golang.org/x/crypto/ssh"
)

const (
	readHeaderTimeout = 30 * time.Second
	preflightMaxAge   = 600
	ownerHost         = "owner" + connections.DomainSuffix
	// A member's key reaches its own API through the owner panel by logging in as this user.
	ownerSSHUser = "owner"

	authBearer = "bearer"
	authSSH    = "ssh"

	openRPC   = "rpc"
	openRelay = "relay"
	openJoin  = "join"

	sshChannel           = "tinfoil-owner-http-v1"
	sshGenerationRequest = "tinfoil-owner-generation-v1"
	sessionHeader        = "X-Tinfoil-Session"
	generationAckTimeout = 10 * time.Second

	ownerProtocol          = "monitor-owner-v1"
	ownerRPCSession        = "owner-rpc"
	sessionSignaturePrefix = "tinfoil owner session v1\x00"
	endorsementPrefix      = "tinfoil-bunker-endorsement-v1\x00"
	sessionTimeout         = 10 * time.Second
	maxCalls               = 4
)

var (
	sshLimits          = sshtransport.Limits{MaxAuthTries: 3, MaxHandshakes: 64, HandshakeTimeout: 10 * time.Second}
	errStaleGeneration = errors.New("Perimeter state is older than the saved generation")
	errNotMember       = errors.New("this key is neither the owner's nor an enrolled identity's, or the Perimeter is locked")
)

type owner struct {
	publicKey   ssh.PublicKey
	fingerprint string
	sessionKey  noise.DHKey
}

type endorsementInput struct {
	Endorsement string `json:"endorsement"`
	Name        string `json:"name"`
	Owner       string `json:"owner"`
}

// endorses answers whether the owner signed a bunker's name and owner key, so a console checks no SSH signature itself.
func (o *owner) endorses(api http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", api)
	mux.Handle("POST /endorsed", jsonHandler(maxDocumentBytes, func(_ *http.Request, in endorsementInput) (any, error) {
		raw, err := base64.RawURLEncoding.DecodeString(in.Endorsement)
		var signature ssh.Signature
		return err == nil && ssh.Unmarshal(raw, &signature) == nil &&
			o.publicKey.Verify([]byte(endorsementPrefix+in.Name+"\x00"+in.Owner), &signature) == nil, nil
	}))
	return mux
}

func (s *state) serve(ctx context.Context, sshListener, apiListener net.Listener, o *owner, ui http.Handler) error {
	defer sshListener.Close()
	defer apiListener.Close()

	if o != nil && s.hostKey() == nil {
		return errors.New("an owner requires a host key")
	}

	api, mode := s.adminAPI(true), authBearer
	if o != nil {
		mode = authSSH
	}
	panel := func(api http.Handler) http.Handler {
		if ui == nil {
			return api
		}
		app := http.NewServeMux()
		app.Handle("/", api)
		app.Handle("GET /app/auth.json", jsonHandler(0, func(_ *http.Request, _ struct{}) (any, error) {
			return map[string]string{"mode": mode}, nil
		}))
		app.HandleFunc("GET /app/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			ui.ServeHTTP(w, r)
		})
		return app
	}
	api = panel(api)

	handler := http.NewServeMux()
	handler.Handle("GET /healthz", api)
	if o == nil {
		handler.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if key, err := base64.StdEncoding.Strict().DecodeString(token); ok && err == nil && s.acceptsStorageKey(key) {
				r = r.WithContext(withCaller(r.Context(), caller{Name: config.OwnerName, StorageKey: key}))
			}
			api.ServeHTTP(w, r)
		})
	} else {
		handler.HandleFunc("GET /owner/ws", func(w http.ResponseWriter, r *http.Request) {
			var isOwner bool
			var member string
			c, hello, err := noisetransport.Accept(w, r, noisetransport.Config{Key: o.sessionKey, Prologue: ownerProtocol, Timeout: sessionTimeout,
				AcceptOptions: &websocket.AcceptOptions{InsecureSkipVerify: true}}, func(binding, first []byte) (err error) {
				if isOwner = noisetransport.Signed(o.publicKey, sessionSignaturePrefix)(binding, first) == nil; !isOwner {
					member, err = s.sessionMember(binding, first)
				}
				return err
			})
			if err != nil {
				return
			}
			var open struct {
				Open       string `json:"open"`
				InstanceID string `json:"instance_id"`
				Key        string `json:"key"`
				Invite     string `json:"invite"`
			}
			err = json.Unmarshal(hello, &open)
			ctx, end := context.WithCancel(r.Context())
			defer end()
			switch {
			case err == nil && open.Open == openRPC:
				served := api
				if !isOwner {
					served = s.memberAPI(ctx, end, member)
				}
				rpc := s.ownerRPC(o.endorses(served), isOwner)
				if !isOwner {
					rpc = s.memberRPC(end, member, rpc)
				}
				c.ServeRPC(ctx, maxCallBytes, maxCalls, rpc)
			case err == nil && open.Open == openRelay:
				if err := s.authorizeRelay(ctx, end, isOwner, member, open.InstanceID); err != nil {
					c.Conn.Close(websocket.StatusPolicyViolation, err.Error())
					return
				}
				sandbox.RelayOwner(ctx, s.relays, c.Conn, open.InstanceID)
			case err == nil && open.Open == openJoin && !isOwner:
				key, _ := noisetransport.ParseSigner(open.Key)
				if err := s.joins.add(o.publicKey, key, open.Invite); err != nil {
					c.Conn.Close(websocket.StatusPolicyViolation, err.Error())
					return
				}
				c.Write(ctx, nil)
				c.Conn.Close(websocket.StatusNormalClosure, "")
			default:
				c.Conn.Close(websocket.StatusPolicyViolation, noisetransport.ErrMalformed.Error())
			}
		})
	}

	server := &http.Server{Handler: allowOrigins(ownerOrigins, handler), ReadHeaderTimeout: readHeaderTimeout}
	defer server.Close()

	serving, stop := context.WithCancelCause(ctx)
	go func() {
		stop(server.Serve(apiListener))
	}()
	context.AfterFunc(serving, func() {
		sshListener.Close()
	})
	sshtransport.Serve(sshListener, s.hostKey, sshLimits, s.handlerForKey(o, api, panel), func(err error) { log.Printf("ssh: %v", err) })
	stop(errors.New("the SSH listener closed"))
	if ctx.Err() != nil {
		return nil
	}
	return context.Cause(serving)
}

func (s *state) handlerForKey(o *owner, api http.Handler, panel func(http.Handler) http.Handler) sshtransport.HandlerForKey {
	return func(conn ssh.ConnMetadata, key ssh.PublicKey) (sshtransport.Handler, error) {
		if o != nil && ssh.FingerprintSHA256(key) == o.fingerprint {
			return s.ownerTunnel(api), nil
		}
		if _, certified := key.(*ssh.Certificate); o != nil && !certified && conn.User() == ownerSSHUser && s.admitsPanel(ssh.FingerprintSHA256(key)) {
			return s.memberTunnel(ssh.FingerprintSHA256(key), panel), nil
		}
		if publisher, err := s.routes.PublisherTunnel(conn.User(), key, func(fingerprint string) (bool, error) {
			if _, unlocked := s.generation(); !unlocked {
				return false, errLocked
			}
			_, trusted := s.identities.Lookup(fingerprint)
			return trusted, nil
		}); publisher != nil || err != nil {
			return publisher, err
		}
		if cert, ok := key.(*ssh.Certificate); ok && identityCA != nil {
			return s.certificateTunnel(cert)
		}
		fingerprint := ssh.FingerprintSHA256(key)
		if st := s.settings.Load(); st == nil || st.NameByFingerprint[fingerprint] == "" {
			return nil, errNoAccess
		}
		return s.agentTunnel(fingerprint), nil
	}
}

func (s *state) certificateTunnel(cert *ssh.Certificate) (sshtransport.Handler, error) {
	p, err := certificates.SSHUser(identityCA, cert)
	if err != nil {
		return nil, err
	}
	if _, err := s.bindCertificate(p); err != nil {
		return nil, err
	}
	return func(conn *ssh.ServerConn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request) {
		if s.registerCertificate(p, time.Unix(int64(cert.ValidBefore), 0)) == nil {
			s.agentTunnel(p.Key)(conn, chans, reqs)
		}
	}, nil
}

var (
	errKeyIdentity = errors.New("this certificate's key ID names an identity that signs in with a key")
	errOwnerKeyID  = errors.New("the key ID owner is reserved for the Perimeter's owner")
)

// A certificate must not act as an identity that signs in with a key, nor as the owner.
func (s *state) bindCertificate(p facts.Principal) (facts.Principal, error) {
	st := s.settings.Load()
	if st == nil {
		return p, errLocked
	}
	if p.Name == config.OwnerName {
		return p, errOwnerKeyID
	}
	groups, ok := st.BindCertificate(p.Name, p.Groups)
	if !ok {
		return p, errKeyIdentity
	}
	p.Groups, p.Attributes = groups, st.Identities[p.Name].Attributes
	return p, nil
}

// Binding and registering under one lock with the settings swap means a session never keeps a binding older settings made.
func (s *state) registerCertificate(p facts.Principal, expires time.Time) (err error) {
	s.locked(func(held) {
		if p, err = s.bindCertificate(p); err != nil {
			return
		}
		var end func()
		if end, err = s.identities.Register(p.Key, p, false); err == nil {
			time.AfterFunc(time.Until(expires), end)
		}
	})
	return err
}

func (s *state) ownerTunnel(api http.Handler) sshtransport.Handler {
	return func(_ *ssh.ServerConn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request) {
		go ssh.DiscardRequests(reqs)
		for nc := range chans {
			go s.serveOwnerChannel(nc, api, true)
		}
	}
}

// A member's SSH session serves the same API as its Noise session, for as long as the connection lasts.
func (s *state) memberTunnel(fingerprint string, panel func(http.Handler) http.Handler) sshtransport.Handler {
	return func(conn *ssh.ServerConn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request) {
		ctx, end := context.WithCancel(s.life)
		defer end()
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		api := panel(s.memberAPI(ctx, end, fingerprint))
		go ssh.DiscardRequests(reqs)
		for nc := range chans {
			if !s.admitsPanel(fingerprint) {
				nc.Reject(ssh.Prohibited, errNotMember.Error())
				continue
			}
			go s.serveOwnerChannel(nc, api, false)
		}
	}
}

func (s *state) agentTunnel(fingerprint string) sshtransport.Handler {
	return func(_ *ssh.ServerConn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request) {
		sshtransport.ServeDirect(chans, reqs, func(ctx context.Context, network, host string, port uint32, accept func() (net.Conn, error)) error {
			if !s.waiting.TryAcquire(waitingStreamBytes) {
				return errTooManyWaiting
			}
			err := s.standing.Acquire(ctx, streamBytes)
			s.waiting.Release(waitingStreamBytes)
			if err != nil {
				return err
			}
			defer s.standing.Release(streamBytes)
			ctx, cancel, ok := s.identities.Hold(ctx, fingerprint)
			if !ok {
				return errNoAccess
			}
			defer cancel()
			return s.open(ctx, fingerprint, network, host, port, accept)
		})
	}
}

var errTooManyWaiting = errors.New("too many connections are waiting for memory")

func (s *state) open(ctx context.Context, fingerprint, network, host string, port uint32, accept func() (net.Conn, error)) error {
	if network == "tcp" && sandbox.ReservedRoute(host) {
		if routed, release, ok := s.holdRoutes(ctx, fingerprint); ok {
			defer release()
			if err := netx.Proxy(s.routes.DialContext, connections.RelayDrain)(routed, network, host, port, accept); err != nil {
				return sandbox.ErrRouteUnavailable
			}
			return nil
		}
	}
	if s.settings.Load() == nil {
		return errLocked
	}
	p, known := s.identities.Lookup(fingerprint)
	if !known {
		return errNoAccess
	}
	if host != agentHost || network != "tcp" {
		return s.table.Open(p)(ctx, network, host, port, accept)
	}
	if port != agentPort {
		return fmt.Errorf("%s uses HTTP on port %d inside the SSH tunnel", agentHost, agentPort)
	}
	conn, err := accept()
	if err != nil {
		return err
	}
	ctx, end := context.WithCancel(ctx)
	defer end()
	netx.ServeConn(ctx, conn, &http.Server{Handler: s.agentAPI(ctx, end, fingerprint)})
	return nil
}

func selectTarget(target connector.Target, candidates []core.Candidate) (name string, explicit bool, err error) {
	if named, found := strings.CutSuffix(target.Host, connections.DomainSuffix); found {
		return named, true, nil
	}
	name, explicit, err = core.BestClaim(target, candidates)
	if errors.Is(err, core.ErrAmbiguousTarget) {
		err = fmt.Errorf("%w as <connection>%s", err, connections.DomainSuffix)
	}
	return name, explicit, err
}

func (s *state) reaches(_ context.Context, p facts.Principal, connection string) bool {
	current, known := s.identities.Lookup(p.Key)
	return known && s.settings.Load().Reaches(current.Name, current.Groups, connection)
}

func allowOrigins(origins []string, next http.Handler) http.Handler {
	if len(origins) == 0 {
		return next
	}
	return cors.New(cors.Options{
		AllowOriginFunc: func(origin string) bool { return slices.Contains(origins, origin) },
		AllowedHeaders:  []string{"Authorization", "Content-Type", "If-None-Match"},
		ExposedHeaders:  []string{"ETag"},
		MaxAge:          preflightMaxAge,
	}).Handler(next)
}

func (s *state) generationBehind(minimum uint64) bool {
	current, unlocked := s.generation()
	return unlocked && current < minimum
}

type ownerChannelRequest struct {
	Host       string
	Token      string
	Generation uint64
}

type sshGeneration struct{ Generation uint64 }

func (s *state) serveOwnerChannel(nc ssh.NewChannel, api http.Handler, isOwner bool) {
	if nc.ChannelType() != sshChannel {
		nc.Reject(ssh.Prohibited, "owner connections only serve the owner UI and API")
		return
	}
	var options ownerChannelRequest
	if err := ssh.Unmarshal(nc.ExtraData(), &options); err != nil || !validOptions(options) {
		nc.Reject(ssh.Prohibited, "invalid owner channel options")
		return
	}
	if s.generationBehind(options.Generation) {
		nc.Reject(ssh.Prohibited, errStaleGeneration.Error())
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	conn := sshtransport.NewConn(ch, reqs)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { <-conn.Done(); cancel() }()
	acknowledge := func() error {
		current, unlocked := s.generation()
		if !unlocked {
			return nil
		}
		timer := time.AfterFunc(generationAckTimeout, cancel)
		defer timer.Stop()
		ok, err := ch.SendRequest(sshGenerationRequest, true, ssh.Marshal(sshGeneration{Generation: current}))
		if err != nil || !ok {
			return errors.New("owner CLI did not save the generation")
		}
		return nil
	}
	server := &http.Server{Handler: ownerPanelHandler(api, options, acknowledge, isOwner), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: time.Minute, IdleTimeout: time.Minute, MaxHeaderBytes: 8192}
	netx.ServeConn(ctx, conn, server)
}

func validOptions(o ownerChannelRequest) bool {
	token, err := base64.RawURLEncoding.DecodeString(o.Token)
	if err != nil || len(token) != 32 {
		return false
	}
	if o.Host == ownerHost {
		return true
	}
	host, port, err := net.SplitHostPort(o.Host)
	return err == nil && host == "127.0.0.1" && port != "" && !strings.ContainsAny(port, "/?#@ ")
}

func ownerPanelHandler(api http.Handler, options ownerChannelRequest, acknowledge func() error, isOwner bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		panelPage := r.URL.Path == "/app/" || r.URL.Path == "/app/index.html"
		navigation := r.Method == http.MethodGet && panelPage && r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document"
		if r.Host != options.Host || (r.Header.Get("Origin") != "" && r.Header.Get("Origin") != "http://"+options.Host) || (r.Header.Get("Sec-Fetch-Site") == "cross-site" && !navigation) {
			http.Error(w, "foreign browser origin refused", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/app/") && r.Method == http.MethodGet {
			api.ServeHTTP(w, r)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get(sessionHeader)), []byte(options.Token)) != 1 {
			http.Error(w, "local panel session required", http.StatusUnauthorized)
			return
		}
		apiPath := strings.TrimPrefix(r.URL.Path, "/api")
		if (apiPath == "/unlock" && options.Host != ownerHost) || !apiPathAllowed(apiPath) {
			http.NotFound(w, r)
			return
		}
		ctx := r.Context()
		if isOwner {
			ctx = withCaller(ctx, caller{Name: config.OwnerName, MinGeneration: options.Generation, Acknowledge: acknowledge, Session: options.Token})
		}
		r = r.Clone(ctx)
		// The host was checked above; the API answers as over Noise, whose requests name none.
		r.Host = ""
		r.URL.Path = apiPath
		r.URL.RawPath = ""
		api.ServeHTTP(w, r)
	})
}

func (s *state) ownerRPC(api http.Handler, isOwner bool) func(context.Context, noisetransport.Call) noisetransport.Reply {
	return func(ctx context.Context, call noisetransport.Call) noisetransport.Reply {
		if !validRPCPath(call.Path) || (call.Method != http.MethodGet && call.Method != http.MethodPost) || (call.Method == http.MethodGet && len(call.Body) != 0) {
			return noisetransport.Reply{Status: http.StatusBadRequest, Body: []byte(noisetransport.ErrMalformed.Error())}
		}
		if s.generationBehind(call.Generation) {
			return noisetransport.Reply{Status: http.StatusConflict, Body: []byte(errStaleGeneration.Error())}
		}
		if call.Method == http.MethodPost {
			ctx = context.WithoutCancel(ctx)
		}
		if isOwner {
			ctx = withCaller(ctx, caller{Name: config.OwnerName, MinGeneration: call.Generation, Session: ownerRPCSession})
		}
		r, err := http.NewRequestWithContext(ctx, call.Method, call.Path, bytes.NewReader(call.Body))
		if err != nil {
			return noisetransport.Reply{Status: http.StatusBadRequest, Body: []byte(noisetransport.ErrMalformed.Error())}
		}
		if call.Method == http.MethodPost {
			r.Header.Set("Content-Type", "application/json")
		}
		if call.ETag != "" {
			r.Header.Set("If-None-Match", call.ETag)
		}
		recorder := httptest.NewRecorder()
		api.ServeHTTP(recorder, r)
		return noisetransport.Reply{Status: recorder.Code, Body: recorder.Body.Bytes(), ETag: recorder.Header().Get("ETag")}
	}
}

// A member's hello names the enrolled key that signs it, checked before membership so a stranger cannot test someone else's key.
// A key asking to join only signs its hello; its session does nothing else.
func (s *state) sessionMember(binding, first []byte) (string, error) {
	var hello struct {
		Key  string `json:"key"`
		Open string `json:"open"`
	}
	_ = json.Unmarshal(first, &hello)
	key, valid := noisetransport.ParseSigner(hello.Key)
	if !valid {
		return "", errNotMember
	}
	fingerprint := ssh.FingerprintSHA256(key)
	if noisetransport.Signed(key, sessionSignaturePrefix)(binding, first) != nil || (hello.Open != openJoin && !s.admitsMember(fingerprint)) {
		return "", errNotMember
	}
	return fingerprint, nil
}

// A locked Perimeter knows no identity, so it admits any key until it unlocks.
func (s *state) admitsMember(fingerprint string) bool {
	if _, unlocked := s.generation(); !unlocked {
		return true
	}
	_, known := s.identities.Lookup(fingerprint)
	return known
}

// A locked Perimeter lets any key try to unlock it over SSH; an unlocked one opens the panel to identities whose access allows it, and every other login keeps its usual path.
func (s *state) admitsPanel(fingerprint string) bool {
	st := s.settings.Load()
	if st == nil {
		return true
	}
	p, known := s.identities.Lookup(fingerprint)
	return known && !st.ActionOff(p, config.OverviewPanel)
}

// A session admitted while locked ends at its first call once the Perimeter unlocks without knowing its key, before the call can learn anything.
func (s *state) memberRPC(end func(), fingerprint string, rpc func(context.Context, noisetransport.Call) noisetransport.Reply) func(context.Context, noisetransport.Call) noisetransport.Reply {
	return func(ctx context.Context, call noisetransport.Call) noisetransport.Reply {
		if !s.admitsMember(fingerprint) {
			end()
			return noisetransport.Reply{Status: http.StatusForbidden, Body: []byte(errNotMember.Error())}
		}
		return rpc(ctx, call)
	}
}

// A member's relay to a bunker is its own stream, opened by the relay route's call and held while the relay runs.
func (s *state) authorizeRelay(ctx context.Context, end func(), isOwner bool, member, instance string) error {
	if isOwner {
		return nil
	}
	p, ok := s.identities.Lookup(member)
	if !ok {
		return errNoAgent
	}
	call := perimeterCall(config.BunkersRelay, nil)
	call.Details = map[string]string{"instance_id": instance}
	a := perimeterStream(member, p.Name)
	a.opened = &request{kind: config.KindOperation, event: facts.Capture(call, nil)}
	var refused *refusal
	s.locked(func(h held) {
		if refused = h.authorize(ctx, a, a.opened); refused == nil {
			h.admissions.Hold(ctx, a, end)
		}
	})
	if refused != nil {
		return refused
	}
	return nil
}

func validRPCPath(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") && !strings.Contains(raw, "\\") &&
		u.Scheme == "" && u.Host == "" && u.User == nil && u.Opaque == "" && u.Fragment == "" &&
		path.Clean(u.Path) == u.Path && apiPathAllowed(u.Path)
}

func apiPathAllowed(p string) bool {
	return !strings.Contains(p, "..") && !strings.Contains(p, "\\") && !slices.ContainsFunc([]string{"/app", "/owner"}, func(reserved string) bool {
		return p == reserved || strings.HasPrefix(p, reserved+"/")
	})
}
