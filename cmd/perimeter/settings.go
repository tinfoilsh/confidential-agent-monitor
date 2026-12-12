package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pmezard/go-difflib/difflib"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/config"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/connections"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/format"
	"github.com/tinfoilsh/confidential-agent-monitor/connector/credential"
	"github.com/tinfoilsh/confidential-agent-monitor/connector/worker"
	"github.com/tinfoilsh/confidential-agent-monitor/core"
	"github.com/tinfoilsh/confidential-agent-monitor/core/certificates"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"github.com/tinfoilsh/confidential-agent-monitor/core/tomledit"
	"github.com/tinfoilsh/confidential-agent-monitor/core/transport/netx"
	"golang.org/x/crypto/ssh"
)

type settings struct {
	*config.Config
	ownerConfig func() (json.RawMessage, error)
	policy      *config.Program
	catalog     map[string]config.CatalogEntry
	catalogID   string
	authority   *certificates.Authority
	hostKey     ssh.Signer
	connections map[string]*installed
}

type installed struct {
	*connections.Setup
	secrets      map[string]*credential.Value
	placeholders map[string]string
}

type settingsPlan struct {
	next        *settings
	source      string
	credentials format.Secrets
	renamed     map[string]string
	updates     []string
	remove      []string
}

type settingsWrite struct {
	source      *string
	changes     []tomledit.Change
	derive      func(held) ([]tomledit.Change, error)
	credentials format.Secrets
	check       func(held) error
	saved       *savedAnswer
	// keys maps a connection to the SSH or SFTP connection whose stored key it takes.
	keys map[string]string
}

var (
	errPolicyConflict = httpError{errors.New("policy changed; reload it and review a new diff before applying"), http.StatusConflict}
	errPolicyFile     = httpError{errors.New("the policy is loaded from a file; change it there"), http.StatusForbidden}
)

var errCredentialChanged = errors.New("credential changed; start again")

const credentialTimeout = 30 * time.Second

func rebuildAll(string) bool { return true }

func (s *state) writeSettings(ctx context.Context, w settingsWrite) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	h := held{s}
	if w.check == nil {
		w.check = func(held) error { return nil }
	}

	s.mu.Lock()
	source, current := s.doc.Policy, s.settings.Load()
	var err error
	if w.derive != nil {
		w.changes, err = w.derive(h)
	}
	if err == nil && policyFile != "" && (w.source != nil || len(w.changes) != 0) {
		err = errPolicyFile
	}
	if err == nil {
		err = h.copyKeys(w.credentials, w.keys)
	}
	if err == nil {
		err = w.check(h)
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}

	if w.source != nil {
		source = *w.source
	}
	lib := s.presetLoader(ctx, s.sealer)
	source, cfg, rebuild, renamed, err := current.Edit(source, w.changes, lib, connections.Operations)
	if err != nil {
		return err
	}
	if c, _ := callerFrom(ctx); c.Name != config.OwnerName && !maps.Equal(adminKeys(current.Config), adminKeys(cfg)) {
		return errUnlockOwner
	}
	plan, err := s.prepareSettings(ctx, cfg, source, rebuild, w.credentials, current.authority, current.hostKey)
	if err != nil {
		return err
	}
	for target := range w.keys {
		if c := plan.next.connections[target]; c == nil || !connections.UsesKey(c.Protocol) {
			return fmt.Errorf("connection %s is not an SSH or SFTP connection, so it cannot take an SSH key", target)
		}
	}
	plan.renamed = renamed

	s.mu.Lock()
	if err = w.check(h); err == nil {
		err = h.commitSettings(ctx, plan, w.saved)
	}
	s.mu.Unlock()
	if err == nil {
		s.table.Start()
	}
	return err
}

func (s *state) prepareSettings(ctx context.Context, cfg *config.Config, source string, rebuild func(connection string) bool, credentials format.Secrets, authority *certificates.Authority, hostKey ssh.Signer) (*settingsPlan, error) {
	for name, id := range cfg.Identities {
		for key, value := range id.Attributes {
			validate := identityAttributes[key]
			if validate == nil {
				return nil, fmt.Errorf("identity %s has no field %s", name, key)
			}
			if err := validate(value); err != nil {
				return nil, fmt.Errorf("identity %s %s: %w", name, key, err)
			}
		}
	}
	program, err := config.PreparePolicy[requestFacts](ctx, cfg, basePolicy)
	if err != nil {
		return nil, err
	}

	next := &settings{Config: cfg, policy: program, authority: authority, hostKey: hostKey, connections: map[string]*installed{}}
	next.ownerConfig = sync.OnceValues(func() (json.RawMessage, error) {
		view, err := cfg.OwnerView()
		if err != nil {
			return nil, err
		}
		return json.Marshal(view)
	})
	plan := &settingsPlan{next: next, source: source, credentials: credentials}
	var current map[string]*installed
	if st := s.settings.Load(); st != nil {
		current = st.connections
	}
	for _, name := range slices.Sorted(maps.Keys(next.Connections)) {
		spec, err := next.Spec(name)
		if err != nil {
			return nil, err
		}
		if !connections.Supported(spec.Protocol, development) {
			return nil, fmt.Errorf("connection %s has unknown kind %s", name, spec.Protocol)
		}
		c, exists := current[name]
		if exists && c.Protocol != spec.Protocol {
			plan.remove = append(plan.remove, name)
		}
		if exists && c.Protocol == spec.Protocol && !rebuild(name) && len(credentials[name]) == 0 {
			next.connections[name] = c
			continue
		}
		p, err := connections.Parse(spec)
		if err != nil {
			return nil, fmt.Errorf("connection %s: %w", name, err)
		}
		handles := map[string]*credential.Value{}
		for _, secret := range p.SecretNames {
			handles[secret] = nil
		}
		for secret, raw := range credentials[name] {
			if _, uses := handles[secret]; raw != nil && !uses {
				return nil, fmt.Errorf("connection %s does not use credential %s", name, secret)
			}
			if err := connections.CheckKey(spec.Protocol, secret, raw); err != nil {
				return nil, fmt.Errorf("connection %s private key: %w", name, err)
			}
		}
		next.connections[name] = &installed{Setup: p, secrets: handles, placeholders: map[string]string{}}
		plan.updates = append(plan.updates, name)
	}

	if next.catalog, next.catalogID, err = config.CatalogEntries(cfg); err != nil {
		return nil, err
	}
	for name := range credentials {
		switch _, present := next.Connections[name]; {
		case name == config.PerimeterConnection:
			return nil, fmt.Errorf("connection %s holds no credentials", name)
		case !present:
			return nil, fmt.Errorf("connection %s does not exist", name)
		}
	}
	for name := range current {
		if _, present := next.Connections[name]; !present {
			plan.remove = append(plan.remove, name)
		}
	}
	return plan, nil
}

// A copy takes the key as stored when the edit begins, so a key this edit changes cannot be its source.
func (h held) copyKeys(credentials format.Secrets, keys map[string]string) error {
	for _, target := range slices.Sorted(maps.Keys(keys)) {
		source := keys[target]
		c := h.settings.Load().connections[source]
		raw := h.doc.Credentials.Get(format.SecretID{Connection: source, Name: connections.KeySecret})
		switch {
		case c == nil:
			return fmt.Errorf("connection %s does not exist", source)
		case !connections.UsesKey(c.Protocol):
			return fmt.Errorf("connection %s is not an SSH or SFTP connection", source)
		case connections.PublicKey(c.Protocol, source, raw) == "":
			return fmt.Errorf("connection %s has no private key to copy", source)
		case credentials[source] != nil:
			return fmt.Errorf("connection %s: copy its key in a separate edit from the one that changes it", source)
		}
		credentials.Set(format.SecretID{Connection: target, Name: connections.KeySecret}, raw)
	}
	return nil
}

func (s held) commitSettings(ctx context.Context, plan *settingsPlan, saved *savedAnswer) (err error) {
	current := s.doc
	next := current
	next.Policy = plan.source
	next.Credentials = next.Credentials.Clone()
	for to, from := range plan.renamed {
		if values, ok := current.Credentials[from]; ok {
			next.Credentials[to] = maps.Clone(values)
		}
	}
	for connection, values := range plan.credentials {
		for name, raw := range values {
			next.Credentials.Set(format.SecretID{Connection: connection, Name: name}, raw)
		}
	}
	maps.DeleteFunc(next.Credentials, func(connection string, _ map[string]json.RawMessage) bool {
		_, ok := plan.next.Connections[connection]
		return !ok
	})
	client := plan.next.guardedClient()
	for _, connection := range plan.updates {
		c := plan.next.connections[connection]
		for name, value := range c.secrets {
			if value != nil {
				continue
			}
			id := format.SecretID{Connection: connection, Name: name}
			var v *credential.Value
			if v, err = credential.Parse(next.Credentials.Get(id), credential.Options{Files: secretFiles, Client: client, Timeout: credentialTimeout, Save: func(ctx context.Context, before, after json.RawMessage) error {
				return s.replaceValue(ctx, id, v, before, after)
			}}); err != nil {
				return fmt.Errorf("credential %s/%s: %w", connection, name, err)
			}
			c.secrets[name], c.placeholders[name] = v, connections.Placeholder(next.Keys, id)
		}
	}
	next.Enrolled = maps.Clone(next.Enrolled)
	if next.Enrolled == nil {
		next.Enrolled = map[string]bool{}
	}
	for fingerprint := range plan.next.NameByFingerprint {
		next.Enrolled[fingerprint] = true
	}
	next.Used = map[string]map[string]int{}
	for name, counts := range current.Used {
		next.Used[name] = maps.Clone(counts)
		rules := plan.next.Identities[name].Rules
		maps.DeleteFunc(next.Used[name], func(key string, _ int) bool {
			rule, _, _ := strings.Cut(key, "/")
			_, kept := rules[rule]
			return !kept
		})
		if len(next.Used[name]) == 0 {
			delete(next.Used, name)
		}
	}
	var revoked []string
	next.UnlockSlots = maps.Clone(current.UnlockSlots)
	maps.DeleteFunc(next.UnlockSlots, func(fingerprint, name string) bool {
		if isAdmin(plan.next.Config, fingerprint) {
			return false
		}
		revoked = append(revoked, name)
		return true
	})
	next.Revision++
	if err := s.commit(ctx, next); err != nil {
		return err
	}
	s.deleteUnlockSlots(ctx, revoked...)

	// An answered proposal must leave pending before the loop below would outdate it.
	if saved != nil {
		s.appendSavedReview(saved.record, saved.review)
	}
	for _, name := range plan.remove {
		s.table.Remove(name)
	}
	for _, name := range plan.updates {
		c := plan.next.connections[name]
		s.table.Stage(name, c.Network, c.Claim, s.connectorOpener(plan.next, name, c))
	}
	previous := s.settings.Swap(plan.next)
	if previous != nil {
		for fingerprint := range previous.NameByFingerprint {
			if _, kept := plan.next.NameByFingerprint[fingerprint]; !kept {
				s.identities.Unregister(fingerprint)
			}
		}
		// A certificate binds when it registers, so after any change to what it could bind to, every one registers again.
		if !reflect.DeepEqual(certificateBindings(previous.Config), certificateBindings(plan.next.Config)) {
			s.identities.UnregisterShared()
		}
	}
	for fingerprint := range plan.next.NameByFingerprint {
		p, _ := plan.next.Config.Principal(fingerprint)
		s.identities.Register(fingerprint, p, true)
	}
	for r := range s.records.All() {
		if r.State != format.RecordPending || r.Changes == nil {
			continue
		}
		f := r.summaryFacts()
		if _, _, raw, err := s.draftProposal(plan.next, plan.source, f.Principal, f.Connection, f.Title, r.Changes, s.mayProposeOthers(plan.next, f.Principal)); err == nil {
			r.Facts = raw
		} else {
			s.outdateRecord(r)
		}
	}
	s.recheckAll()
	return nil
}

// Every declared name counts, since a certificate may not take a key identity's name.
func certificateBindings(cfg *config.Config) map[string]config.Identity {
	bindings := map[string]config.Identity{}
	for name, id := range cfg.Identities {
		bindings[name] = config.Identity{}
		if id.Certificate {
			bindings[name] = config.Identity{Certificate: id.Certificate, Groups: id.Groups, Attributes: id.Attributes}
		}
	}
	return bindings
}

func reviewed(revision *uint64) func(held) error {
	return func(h held) error {
		if revision != nil && *revision != h.doc.Revision {
			return errPolicyConflict
		}
		return nil
	}
}

type policyDiff struct {
	SourceDiff    string `json:"source_diff"`
	EffectiveDiff string `json:"effective_diff"`
}

func sourceDiff(a, b string) string {
	text, _ := difflib.GetUnifiedDiffString(difflib.UnifiedDiff{A: difflib.SplitLines(a), B: difflib.SplitLines(b), FromFile: "active/policy.toml", ToFile: "proposed/policy.toml", Context: 3})
	return text
}

var errPreviewFetches = httpError{errors.New("only the owner previews a policy that changes catalogs or allow_networks"), http.StatusForbidden}

// Loading a policy fetches its catalogs through its allowed networks, so an identity's preview may change neither.
func checkFetchesUnchanged(before, after string) error {
	old, err := tomledit.Read(before)
	if err != nil {
		return err
	}
	next, err := tomledit.Read(after)
	if err != nil {
		return err
	}
	for _, key := range []string{"catalogs", "allow_networks"} {
		if !reflect.DeepEqual(old[key], next[key]) {
			return errPreviewFetches
		}
	}
	return nil
}

func (s *state) previewPolicy(ctx context.Context, base format.Document, before *settings, source string) (*policyDiff, error) {
	lib := s.presetLoader(ctx, s.sealer)
	source, cfg, _, _, err := before.Edit(source, nil, lib, connections.Operations)
	if err != nil {
		return nil, err
	}
	plan, err := s.prepareSettings(ctx, cfg, source, rebuildAll, nil, before.authority, before.hostKey)
	if err != nil {
		return nil, err
	}
	beforeText, err := before.Config.Effective()
	if err != nil {
		return nil, err
	}
	afterText, err := plan.next.Config.Effective()
	if err != nil {
		return nil, err
	}
	return &policyDiff{SourceDiff: sourceDiff(base.Policy, source), EffectiveDiff: sourceDiff(beforeText, afterText)}, nil
}

func guardedDialer(allowed []netip.Prefix, network string) *net.Dialer {
	return &net.Dialer{Timeout: connections.DialTimeout, Control: netx.Guard(allowed, network)}
}

func (st *settings) guardedClient() *http.Client {
	return &http.Client{Transport: connections.UserAgentTransport{RoundTripper: netx.Transport(guardedDialer(st.AllowNetworks, "tcp").DialContext)}, CheckRedirect: netx.RefuseRedirects}
}

func (m adminMount) retryConnection(r *http.Request, _ struct{}) (any, error) {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	name := r.PathValue("connection")
	st := m.settings.Load()
	c := st.connections[name]
	if c == nil {
		return nil, httpError{fmt.Errorf("no connection %s", name), http.StatusNotFound}
	}
	if m.table.Connections()[name].State != core.StateError {
		return m.viewAfter(r, nil)
	}
	m.table.Stage(name, c.Network, c.Claim, m.connectorOpener(st, name, c))
	m.table.Start()
	return m.viewAfter(r, nil)
}

func (s *state) connectorOpener(st *settings, name string, c *installed) core.Opener {
	grants := worker.Grants{Dial: s.routes.RouteDial(c.Hosts, s.identities.Fingerprints, guardedDialer(st.AllowNetworks, c.Network).DialContext), Secrets: map[string]worker.Secret{}, Flow: s.flow,
		Certificate: func(name string) (*tls.Certificate, error) {
			return st.authority.Issue(name, leafLifetime, leafBackdate)
		}}
	if c.NeedsHostKey {
		grants.HostKey = st.hostKey
	}
	for name, value := range c.secrets {
		grants.Secrets[name] = worker.Secret{Configured: value.Configured(), OAuth: value.OAuth(), Placeholder: c.placeholders[name], Value: value.Value}
	}
	if workers == nil {
		return func(ctx context.Context) (connector.Instance, error) { return c.Open(ctx, grants.Host()) }
	}
	return func(ctx context.Context) (connector.Instance, error) {
		data, err := json.Marshal(c.ConnectionSpec)
		if err != nil {
			return connector.Instance{}, err
		}
		p, err := worker.Launch(ctx, workers.Start, data, grants, workerLimits, func(err error) {
			log.Printf("connection %s: connector worker exited: %v", name, err)
		})
		if err != nil {
			return connector.Instance{}, err
		}
		return p.Instance(), nil
	}
}

func (s held) secretUnchanged(id format.SecretID, value *credential.Value, before json.RawMessage) bool {
	c := s.settings.Load().connections[id.Connection]
	return c != nil && c.secrets[id.Name] == value && bytes.Equal(s.doc.Credentials.Get(id), before)
}

func (s *state) replaceValue(ctx context.Context, id format.SecretID, value *credential.Value, before, after json.RawMessage) error {
	err := errCredentialChanged
	s.locked(func(h held) {
		if h.secretUnchanged(id, value, before) {
			next := h.doc
			next.Credentials = next.Credentials.Clone()
			next.Credentials.Set(id, bytes.Clone(after))
			err = h.commit(ctx, next)
		}
	})
	return err
}

func (s *state) signInCredential(connection, name string) (json.RawMessage, func(context.Context, json.RawMessage) error, error) {
	id := format.SecretID{Connection: connection, Name: name}
	var value *credential.Value
	var before json.RawMessage
	s.locked(func(h held) {
		if c := s.settings.Load().connections[connection]; c != nil {
			value = c.secrets[name]
		}
		before = bytes.Clone(h.doc.Credentials.Get(id))
	})
	if value == nil {
		return nil, nil, errors.New("credential does not exist")
	}
	return before, func(ctx context.Context, raw json.RawMessage) error {
		return s.writeSettings(ctx, settingsWrite{credentials: format.Secrets{connection: {name: raw}}, check: func(h held) error {
			if !h.secretUnchanged(id, value, before) {
				return errCredentialChanged
			}
			return nil
		}})
	}, nil
}

// An unlock is not a call, so a restore that changes the policy is recorded as the owner's enroll.
func (s *state) restoreDevice(ctx context.Context, publicKey string) error {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey))
	if err != nil {
		return fmt.Errorf("device public key: %w", err)
	}
	publicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	digest := sha256.Sum256([]byte(publicKey))
	device := map[string]config.Enrollment{fmt.Sprintf("device-%x", digest[:8]): {Key: publicKey, Routes: true, Restore: true}}
	changed, err := s.enroll(ctx, device)
	if changed {
		s.locked(func(h held) {
			h.auditOwnerCall(facts.Observation{Operation: &facts.Operation{Action: config.IdentitiesEnroll}, Details: device}, err)
		})
	}
	return err
}

func (s *state) enroll(ctx context.Context, identities map[string]config.Enrollment) (changed bool, err error) {
	err = s.writeSettings(ctx, settingsWrite{derive: func(h held) ([]tomledit.Change, error) {
		changes, err := h.settings.Load().Enroll(identities, h.doc.Enrolled, identityAttributes)
		changed = len(changes) != 0
		return changes, err
	}})
	return changed, err
}
