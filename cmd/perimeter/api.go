package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/klauspost/compress/gzhttp"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/config"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/connections"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/format"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/sandbox"
	"github.com/tinfoilsh/confidential-agent-monitor/connector/catalog"
	"github.com/tinfoilsh/confidential-agent-monitor/connector/credential"
	"github.com/tinfoilsh/confidential-agent-monitor/core"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"github.com/tinfoilsh/confidential-agent-monitor/core/tomledit"
	"github.com/tinfoilsh/confidential-agent-monitor/core/transport/netx"
	"golang.org/x/crypto/ssh"
)

const (
	maxDocumentBytes = 16 << 20
	maxCallBytes     = 2 * maxDocumentBytes
	maxAgentBytes    = 96 << 10
	adminPrefix      = "/admin"
	agentHost        = config.AgentConnection + connections.DomainSuffix
	agentPort        = 80
)

var errLocked = httpError{errors.New("the Perimeter is locked"), http.StatusLocked}

var errOAuthLoopback = errors.New("this service only accepts sign-ins from a loopback address; open this Perimeter on your own computer to sign in")

type caller struct {
	Name          string
	Key           string
	MinGeneration uint64
	Acknowledge   func() error
	Session       string
	StorageKey    []byte
	Stream        *stream
}

type callerKey struct{}

func withCaller(ctx context.Context, c caller) context.Context {
	return context.WithValue(ctx, callerKey{}, c)
}

func callerFrom(ctx context.Context) (caller, bool) {
	c, ok := ctx.Value(callerKey{}).(caller)
	return c, ok
}

func jsonHandler[T any](limit int64, fn func(*http.Request, T) (any, error)) http.HandlerFunc {
	return gzhttp.GzipHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		var req T
		if r.Method == http.MethodPost {
			raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
			if err == nil {
				err = facts.DecodeNumbers(raw, &req)
			}
			if err != nil {
				fail(w, err)
				return
			}
		}
		value, err := fn(r, req)
		var response []byte
		if err == nil {
			response, err = json.Marshal(value)
		}
		if c, ok := callerFrom(r.Context()); ok && c.Acknowledge != nil && err == nil {
			err = c.Acknowledge()
		}
		if err != nil {
			fail(w, err)
			return
		}
		if r.Method == http.MethodGet {
			tag := fmt.Sprintf(`W/"%x"`, sha256.Sum256(response))
			w.Header().Set("ETag", tag)
			for _, known := range strings.Split(r.Header.Get("If-None-Match"), ",") {
				known = strings.TrimSpace(known)
				if known == "*" || strings.TrimPrefix(known, "W/") == strings.TrimPrefix(tag, "W/") {
					w.WriteHeader(http.StatusNotModified)
					return
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(response)
	}))
}

func fail(w http.ResponseWriter, err error) {
	status := http.StatusBadRequest
	var specific interface{ HTTPStatus() int }
	if errors.As(err, &specific) {
		status = specific.HTTPStatus()
	}
	http.Error(w, err.Error(), status)
}

type httpError struct {
	error
	status int
}

func (e httpError) HTTPStatus() int { return e.status }

type unlockInput struct {
	Generation uint64 `json:"generation"`
	StorageKey []byte `json:"storage_key,omitempty"`
	DeviceKey  string `json:"device_key,omitempty"`
}

type sourceInput struct {
	Revision *uint64 `json:"revision,omitempty"`
	Source   string  `json:"source"`
}

type editsInput struct {
	Revision    *uint64           `json:"revision,omitempty"`
	Changes     []tomledit.Change `json:"changes"`
	Credentials format.Secrets    `json:"credentials,omitempty"`
}

type sshConfigInput struct {
	Config     string `json:"config"`
	KnownHosts string `json:"known_hosts"`
}

type answerInput struct {
	Answer
	Revision uint64 `json:"revision"`
}

func (s *state) adminAPI(owner bool) http.Handler {
	m := adminMount{s, owner}
	mux := http.NewServeMux()
	mux.Handle("GET /healthz", jsonHandler(0, func(r *http.Request, _ struct{}) (any, error) {
		var health struct {
			State string `json:"state,omitempty"`
		}
		if _, authenticated := callerFrom(r.Context()); owner && authenticated {
			present, err := format.Exists(r.Context(), s.bucket)
			if err != nil {
				return nil, httpError{err, http.StatusServiceUnavailable}
			}
			health.State = map[bool]string{false: "absent", true: "present"}[present]
		}
		return health, nil
	}))
	mux.Handle("POST /unlock", jsonHandler(maxDocumentBytes, func(r *http.Request, req unlockInput) (any, error) {
		c, err := requestCaller(r)
		if err != nil {
			return nil, err
		}
		key := req.StorageKey
		if len(key) == 0 {
			key = c.StorageKey
		}
		req.Generation = max(req.Generation, c.MinGeneration)
		defer clear(key)
		ctx := withCaller(r.Context(), c)
		initialized, err := s.unlock(ctx, key, req.Generation, nil)
		if err == nil && req.DeviceKey != "" {
			err = s.restoreDevice(ctx, req.DeviceKey)
		}
		view, err := m.viewAfter(r, err)
		view.Initialized = initialized
		return view, err
	}))
	// The overview includes the whole policy, so reading it needs policy.read as well.
	overview := func(adminMount, *http.Request, any) ([]facts.Observation, error) {
		return []facts.Observation{perimeterCall(config.OverviewRead, map[string]any{}), perimeterCall(config.PolicyRead, map[string]any{})}, nil
	}
	mux.Handle("GET /{$}", authorizedLockedHandler(m, overview, func(h held, r *http.Request, _ struct{}) (any, error) { return h.view(r) }))

	mux.Handle("GET /policy", authorizedLockedHandler(m, pathCall(config.PolicyRead), func(h held, r *http.Request, _ struct{}) (any, error) {
		doc := h.doc
		result := map[string]any{"source": doc.Policy, "revision": doc.Revision}
		var err error
		if r.URL.Query().Has("effective") {
			result["effective"], err = s.settings.Load().Config.Effective()
		}
		return result, err
	}))
	mux.Handle("GET /policy/global", authorizedHandler(m, 0, pathCall(config.PolicyReadGlobal), func(*http.Request, struct{}) (any, error) {
		source, err := s.settings.Load().Config.GlobalView()
		return map[string]any{"source": source}, err
	}))
	mux.Handle("GET /explain", authorizedLockedHandler(m, pathCall(config.IdentityExplain, "identity"), held.explainIdentity))
	mux.Handle("POST /policy/preview", authorizedHandler(m, maxDocumentBytes, pathCall(config.PolicyPreview), func(r *http.Request, input sourceInput) (any, error) {
		return writeLocked(s, func(base format.Document, before *settings) (*policyDiff, error) {
			if !owner {
				if err := checkFetchesUnchanged(base.Policy, input.Source); err != nil {
					return nil, err
				}
			}
			return s.previewPolicy(r.Context(), base, before, input.Source)
		})
	}))
	mux.Handle("POST /policy", authorizedHandler(m, maxDocumentBytes, policyWriteCalls, func(r *http.Request, input sourceInput) (any, error) {
		return m.viewAfter(r, s.writeSettings(r.Context(), settingsWrite{source: &input.Source, check: reviewed(input.Revision)}))
	}))
	mux.Handle("POST /policy/edits", authorizedHandler(m, maxDocumentBytes, policyEditCalls, func(r *http.Request, input editsInput) (any, error) {
		for _, values := range input.Credentials {
			for name, raw := range values {
				if bytes.Equal(raw, []byte("null")) {
					values[name] = nil
				}
			}
		}
		if err := generateCredentials(input.Credentials); err != nil {
			return nil, err
		}
		err := s.writeSettings(r.Context(), settingsWrite{derive: func(h held) ([]tomledit.Change, error) {
			return h.settings.Load().Cascade(input.Changes), nil
		}, credentials: input.Credentials, check: reviewed(input.Revision)})
		return m.viewAfter(r, err)
	}))
	mux.Handle("POST /ssh-config", authorizedHandler(m, maxDocumentBytes, pathCall(config.PolicyPreview), func(_ *http.Request, input sshConfigInput) (any, error) {
		servers, err := connections.ImportSSHConfig(input.Config, input.KnownHosts)
		if err != nil {
			return nil, httpError{err, http.StatusBadRequest}
		}
		return map[string]any{"servers": servers}, nil
	}))

	mux.Handle("POST /enroll", authorizedHandler(m, maxDocumentBytes, enrollCalls, func(r *http.Request, input map[string]config.Enrollment) (any, error) {
		_, err := s.enroll(r.Context(), input)
		return m.viewAfter(r, err)
	}))
	mux.Handle("POST /labels/{identity}", authorizedLockedHandler(m, bodyCall(config.LabelsWrite, "identity"), held.setLabel))
	// A notification names every waiting request, so only the owner subscribes.
	if owner {
		mux.Handle("POST /push", authorizedLockedHandler(m, pathCall(config.PushWrite), held.subscribe))
		mux.Handle("POST /push/remove", authorizedLockedHandler(m, pathCall(config.PushWrite), func(h held, r *http.Request, sub format.PushSubscription) (any, error) {
			return nil, h.unsubscribe(r.Context(), sub.Endpoint)
		}))
	}

	mux.Handle("POST /connections/{connection}/sign-in", authorizedHandler(m, maxDocumentBytes, pathCall(config.CredentialsWrite, "connection"), s.startSignIn))
	mux.Handle("POST /connections/{connection}/retry", authorizedHandler(m, maxDocumentBytes, pathCall(config.ConnectionsControl, "connection"), m.retryConnection))
	mux.Handle("POST /sign-in/{state}", authorizedHandler(m, maxDocumentBytes, pathCall(config.CredentialsWrite), m.finishSignIn))
	mux.Handle("/connections/{connection}/{control...}", s.requireUnlocked(func(w http.ResponseWriter, r *http.Request) {
		// The owner's use of a connection's controls is not audited.
		if owner {
			s.connectionControl(w, r)
			return
		}
		if err := m.perform(r, pathCall(config.ConnectionsControl, "connection"), nil, func() error { s.connectionControl(w, r); return nil }); err != nil {
			fail(w, err)
		}
	}))
	mux.Handle(sandbox.RelayRoute, authorizedHandler(m, sandbox.MaxRelayBytes, bodyCall(config.BunkersRelay), func(r *http.Request, in sandbox.RelayInput) (any, error) {
		return sandbox.Relay(r.Context(), s.relays, in)
	}))

	mux.Handle("GET /requests", authorizedListHandler(m, config.RequestsRead, func(_ *http.Request, shows func(string) bool) (any, error) {
		var newest []recordSummary
		s.locked(func(h held) { newest = h.summaries(shows) })
		return newest, nil
	}))
	mux.Handle("GET /requests/{id}", authorizedHandler(m, 0, subjectReadCalls(config.RequestsRead, pendingRecordSubject), func(r *http.Request, _ struct{}) (any, error) {
		var live *record
		s.locked(func(h held) {
			if found := h.findRecord(r.PathValue("id")); found != nil {
				copied := *found
				live = &copied
			}
		})
		if live != nil && live.facts != nil {
			live.Scope = live.facts.scope()
			raw, err := json.Marshal(live.facts)
			if err != nil {
				return nil, err
			}
			live.Facts = raw
		}
		switch {
		case live == nil:
			return nil, errRecordGone
		case live.segment != "":
			// A review can follow the audit, as when an expired request is saved as a rule.
			audited, err := s.readAuditRecord(r.Context(), live.segment, live.ID)
			if err == nil {
				audited.State, audited.Reviews = live.State, live.Reviews
			}
			return audited, err
		}
		return live, nil
	}))
	mux.Handle("POST /requests/{id}", authorizedHandler(m, maxDocumentBytes, answerCalls, func(r *http.Request, input answerInput) (any, error) {
		err := s.answerRequest(r.Context(), r.PathValue("id"), input.Answer, input.Revision)
		if err == nil {
			s.awaitTaken(r.Context(), r.PathValue("id"))
		}
		return m.viewAfter(r, err)
	}))

	mux.Handle("GET /catalogs/updates", authorizedHandler(m, 0, pathCall(config.CatalogsRead), func(r *http.Request, _ struct{}) (any, error) {
		return s.catalogUpdates(r.Context())
	}))
	mux.Handle("GET /audit", authorizedListHandler(m, config.AuditRead, func(r *http.Request, shows func(string) bool) (any, error) {
		return s.readAuditPage(r.Context(), r.URL.Query().Get("before"), shows)
	}))
	mux.Handle("GET /audit/{segment}/{id}", authorizedHandler(m, 0, subjectReadCalls(config.AuditRead, auditRecordSubject), func(r *http.Request, _ struct{}) (any, error) {
		return s.readAuditRecord(r.Context(), r.PathValue("segment"), r.PathValue("id"))
	}))
	return mux
}

func (s *state) connectionControl(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("connection")
	handler, setupCtx, release, ok := s.table.Control(name)
	if !ok {
		if _, installed := s.table.Connections()[name]; !installed {
			http.NotFound(w, r)
			return
		}
		http.Error(w, errChanged.Error(), http.StatusConflict)
		return
	}
	defer release()
	ctx, cancel := netx.Bind(r.Context(), setupCtx)
	defer cancel()
	r.Body = http.MaxBytesReader(w, r.Body, maxDocumentBytes)
	http.StripPrefix("/connections/"+name, handler).ServeHTTP(w, r.WithContext(ctx))
}

func (s held) setLabel(r *http.Request, l format.Label) (any, error) {
	identity := r.PathValue("identity")
	if s.identities.Fingerprints(identity) == nil {
		return nil, fmt.Errorf("no identity %s", identity)
	}
	if !config.ValidLabel(l) {
		return nil, fmt.Errorf("a label needs trust in %v and audience in %v", config.Trusts, config.Audiences)
	}
	old := s.label(identity)
	l.Because = map[string]string{}
	if l.Trust != config.InitialLabel.Trust {
		l.Because["trust"] = cmp.Or(old.Because["trust"], "the owner")
	}
	if l.Audience != config.InitialLabel.Audience {
		l.Because["audience"] = cmp.Or(old.Because["audience"], "the owner")
	}
	if err := s.relabel(r.Context(), identity, l, nil); err != nil {
		return nil, err
	}
	return s.view(r)
}

// The owner's writes also return the requests they may have settled, so the console needs no second read.
func (m adminMount) viewAfter(r *http.Request, err error) (v ownerView, _ error) {
	if err != nil {
		return ownerView{}, err
	}
	m.locked(func(h held) {
		if v, err = h.view(r); err == nil && m.isOwner {
			v.Requests = h.summaries(func(string) bool { return true })
		}
	})
	return v, err
}

func requestCaller(r *http.Request) (caller, error) {
	if c, ok := callerFrom(r.Context()); ok {
		return c, nil
	}
	return caller{}, errOwner
}

type agentCatalogView struct {
	CatalogID  string                         `json:"catalog_id"`
	Presets    map[string]config.CatalogEntry `json:"presets"`
	Vocabulary map[string]config.Traits       `json:"vocabulary"`
}

func (s *state) agentAPI(ctx context.Context, end func(), fingerprint string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /connections", agentHandler(s, fingerprint, func(h held, _ *http.Request, _ struct{}, p facts.Principal) (any, error) {
		return h.listing(p), nil
	}))
	mux.HandleFunc("GET /policy", agentHandler(s, fingerprint, func(h held, _ *http.Request, _ struct{}, p facts.Principal) (any, error) {
		return h.agentPolicy(p)
	}))
	mux.HandleFunc("GET /explain", agentHandler(s, fingerprint, held.explainSelf))
	mux.HandleFunc("GET /catalog", agentHandler(s, fingerprint, func(held, *http.Request, struct{}, facts.Principal) (any, error) {
		st := s.settings.Load()
		return agentCatalogView{CatalogID: st.catalogID, Presets: st.catalog, Vocabulary: config.Vocabulary}, nil
	}))
	mux.HandleFunc("GET /policy/proposals/{id}", agentHandler(s, fingerprint, func(h held, r *http.Request, _ struct{}, p facts.Principal) (any, error) {
		record := h.findRecord(r.PathValue("id"))
		if record == nil || record.Changes == nil || !record.summaryFacts().Principal.Same(p) {
			return nil, errRecordGone
		}
		return receipt(record), nil
	}))
	mux.HandleFunc("POST /policy/proposals", jsonHandler(maxAgentBytes, func(r *http.Request, input config.Proposal) (any, error) {
		return s.proposePolicy(r.Context(), fingerprint, input)
	}))
	mux.Handle(adminPrefix+"/", http.StripPrefix(adminPrefix, s.identityAdmin(ctx, end, fingerprint, agentHost, false)))
	return mux
}

// Built once per connection, which is one stream on the perimeter connection for as long as it is open.
func (s *state) identityAdmin(ctx context.Context, end func(), fingerprint, host string, console bool) http.Handler {
	opened, _ := s.identities.Lookup(fingerprint)
	api, a := s.adminAPI(false), perimeterStream(fingerprint, opened.Name)
	a.console = console
	s.locked(func(h held) { h.admissions.Hold(ctx, a, end) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.identities.Lookup(fingerprint)
		switch {
		case !ok || p.Name != a.name:
			fail(w, errNoAgent)
		case r.Host != host || r.URL.Path == "/unlock":
			http.NotFound(w, r)
		default:
			api.ServeHTTP(w, r.WithContext(withCaller(r.Context(), identityCaller(a))))
		}
	})
}

func agentHandler[T any](s *state, fingerprint string, fn func(held, *http.Request, T, facts.Principal) (any, error)) http.HandlerFunc {
	return jsonHandler(maxAgentBytes, func(r *http.Request, input T) (value any, err error) {
		s.locked(func(h held) {
			if p, ok := s.identities.Lookup(fingerprint); ok {
				value, err = fn(h, r, input, p)
			} else {
				err = errNoAgent
			}
		})
		return value, err
	})
}

type fieldMetadata struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Placeholder string `json:"placeholder,omitempty"`
	Account     string `json:"account,omitempty"`
	PublicKey   string `json:"public_key,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

// A credential sent as {"generate": "ssh-ed25519"} is made here, so its private half never leaves the Perimeter.
// Those sent with the same "share" in one request get one key.
func generateCredentials(credentials format.Secrets) error {
	shared := map[string]json.RawMessage{}
	for _, values := range credentials {
		for name, raw := range values {
			var request struct {
				Generate string `json:"generate"`
				Share    string `json:"share"`
			}
			if json.Unmarshal(raw, &request) != nil || request.Generate == "" {
				continue
			}
			generated := shared[request.Share]
			if generated == nil {
				var err error
				if generated, err = connections.GenerateCredential(request.Generate); err != nil {
					return httpError{err, http.StatusBadRequest}
				}
			}
			if request.Share != "" {
				shared[request.Share] = generated
			}
			values[name] = generated
		}
	}
	return nil
}

type ownerView struct {
	Generation  uint64                         `json:"generation"`
	Revision    uint64                         `json:"revision"`
	Config      json.RawMessage                `json:"config"`
	HostKey     string                         `json:"host_key"`
	HostID      string                         `json:"host_id"`
	CA          string                         `json:"ca"`
	Fields      map[string][]fieldMetadata     `json:"fields"`
	Status      map[string]core.Status         `json:"status"`
	Labels      map[string]format.Label        `json:"labels"`
	CatalogID   string                         `json:"catalog_id"`
	Presets     map[string]config.CatalogEntry `json:"presets,omitempty"`
	Initialized bool                           `json:"initialized"`
	Requests    []recordSummary                `json:"requests,omitzero"`
	PushKey     string                         `json:"push_key"`
	Used        map[string]map[string]int      `json:"used,omitempty"`
}

func (s held) view(r *http.Request) (ownerView, error) {
	st, doc := s.settings.Load(), s.doc
	v := ownerView{Generation: doc.Generation, Revision: doc.Revision, HostKey: string(ssh.MarshalAuthorizedKey(st.hostKey.PublicKey())), HostID: s.hostID, CA: doc.Keys.CACert,
		Fields: map[string][]fieldMetadata{}, Status: map[string]core.Status{}, Labels: map[string]format.Label{},
		CatalogID: st.catalogID, Presets: st.catalog, Used: doc.Used}
	if c, _ := callerFrom(r.Context()); c.Name == config.OwnerName {
		v.PushKey = doc.Keys.PushPublicKey
	}
	if r.URL.Query().Get("catalog") == st.catalogID {
		v.Presets = nil
	}
	var err error
	if v.Config, err = st.ownerConfig(); err != nil {
		return ownerView{}, err
	}
	for name, status := range s.table.Connections() {
		v.Status[name] = status
		for secret, placeholder := range st.connections[name].placeholders {
			raw := doc.Credentials.Get(format.SecretID{Connection: name, Name: secret})
			kind, account := credential.Describe(raw)
			v.Fields[name] = append(v.Fields[name], fieldMetadata{Name: secret, Kind: kind, Placeholder: placeholder, Account: account,
				PublicKey: connections.PublicKey(st.connections[name].Protocol, name, raw), Fingerprint: connections.KeyFingerprint(st.connections[name].Protocol, raw)})
		}
	}
	for _, fields := range v.Fields {
		slices.SortFunc(fields, func(a, b fieldMetadata) int { return strings.Compare(a.Name, b.Name) })
	}
	for name := range st.Identities {
		v.Labels[name] = s.label(name)
	}
	return v, nil
}

type connectionListing struct {
	Name         string            `json:"name"`
	Protocol     string            `json:"kind"`
	Host         string            `json:"host"`
	State        core.State        `json:"state"`
	Resolved     config.Resolved   `json:"resolved"`
	Hosts        []string          `json:"hosts"`
	Slots        any               `json:"slots"`
	Placeholders map[string]string `json:"placeholders"`
	Credentials  map[string]string `json:"credentials,omitempty"`
}

func (s held) listing(p facts.Principal) any {
	st, doc := s.settings.Load(), s.doc
	result := struct {
		Identity    string              `json:"identity"`
		CA          string              `json:"ca"`
		Connections []connectionListing `json:"connections"`
	}{p.Name, doc.Keys.CACert, []connectionListing{}}
	status := s.table.Connections()
	for _, name := range slices.Sorted(maps.Keys(status)) {
		c, resolved := st.connections[name], st.Resolve(p.Name, p.Groups, name)
		if !resolved.Reaches {
			continue
		}
		l := connectionListing{Name: name, Protocol: c.Protocol, Host: name + connections.DomainSuffix,
			State: status[name].State, Resolved: resolved, Hosts: c.Discovery, Slots: c.Slots}
		if c.ListsPlaceholders {
			l.Placeholders = maps.Clone(c.placeholders)
			for variable, secret := range st.Preset(name).Catalog.Env {
				if placeholder, ok := c.placeholders[secret]; ok {
					l.Placeholders[variable] = placeholder
				}
			}
		}
		if len(c.secrets) != 0 {
			l.Credentials = map[string]string{}
			for secret := range c.secrets {
				l.Credentials[secret], _ = credential.Describe(doc.Credentials.Get(format.SecretID{Connection: name, Name: secret}))
			}
		}
		result.Connections = append(result.Connections, l)
	}
	return result
}

func (s held) agentPolicy(p facts.Principal) (any, error) {
	visible, err := s.settings.Load().Config.AgentView(p)
	if err != nil {
		return nil, err
	}
	source, err := tomledit.Render(visible)
	return map[string]any{"identity": p.Name, "source": source}, err
}

type signInInput struct {
	Redirect   string          `json:"redirect"`
	Name       string          `json:"name"`
	Credential json.RawMessage `json:"credential"`
}

func (s *state) startSignIn(r *http.Request, req signInInput) (any, error) {
	raw, save, err := s.signInCredential(r.PathValue("connection"), req.Name)
	if err != nil {
		return nil, err
	}
	if req.Credential != nil {
		raw = req.Credential
	} else {
		scope, required := presetScopes(s.settings.Load().Preset(r.PathValue("connection")), req.Name)
		raw = credential.Rescope(raw, scope, required)
	}
	from, _ := callerFrom(r.Context())
	sign, err := s.signIns.Start(r.Context(), s.settings.Load().guardedClient(), raw, req.Redirect, from.Session, save)
	if errors.Is(err, credential.ErrLoopback) {
		err = errOAuthLoopback
	}
	if err != nil {
		return nil, err
	}
	if sign.UserCode != "" {
		return map[string]any{"url": sign.URL, "state": sign.State, "user_code": sign.UserCode, "expires": sign.Expires}, nil
	}
	return map[string]string{"url": sign.URL}, nil
}

// presetScopes reports the OAuth scopes a preset asks for on one of its credentials now.
func presetScopes(p *catalog.Preset, name string) (string, []string) {
	if p == nil || p.Catalog == nil {
		return "", nil
	}
	for _, raw := range p.Catalog.Fields {
		var f struct {
			Key   string `json:"key"`
			OAuth *struct {
				Scope          string   `json:"scope"`
				RequiredScopes []string `json:"required_scopes"`
			} `json:"oauth"`
		}
		// A scope still holding a {value} placeholder is filled by the console, not here.
		if json.Unmarshal(raw, &f) == nil && f.Key == name && f.OAuth != nil && !strings.Contains(f.OAuth.Scope, "{") {
			return f.OAuth.Scope, f.OAuth.RequiredScopes
		}
	}
	return "", nil
}

func (m adminMount) finishSignIn(r *http.Request, req credential.SignInResult) (any, error) {
	from, _ := callerFrom(r.Context())
	pending, err := m.signIns.Finish(r.Context(), r.PathValue("state"), from.Session, req)
	if pending {
		return map[string]bool{"pending": true}, nil
	}
	if err == nil && req.Cancel {
		return nil, nil
	}
	return m.viewAfter(r, err)
}
