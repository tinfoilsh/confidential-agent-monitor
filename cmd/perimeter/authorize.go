package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/config"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/connections"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/format"
	"github.com/tinfoilsh/confidential-agent-monitor/core"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"github.com/tinfoilsh/confidential-agent-monitor/core/transport/netx"
)

type refusal struct{ format.Refusal }

func refuse(c format.Cause, reasons ...string) *refusal {
	return &refusal{format.Refusal{Cause: c, Reasons: reasons}}
}

func (r *refusal) Error() string { return strings.Join(r.Reasons, "; ") }

// An expired ask is forbidden too, since a retry would only ask again.
func (r *refusal) HTTPStatus() int {
	switch {
	case r == errChanged || r == errRemoved:
		return http.StatusConflict
	case r.Cause == format.CausePrecondition:
		return http.StatusServiceUnavailable
	case r.Cause == format.CauseInvalid:
		return http.StatusBadRequest
	}
	return http.StatusForbidden
}

func precondition(err error) *refusal {
	if err == nil {
		return nil
	}
	return refuse(format.CausePrecondition, err.Error())
}

func (r *refusal) recordState() format.RecordState {
	switch r.Cause {
	case format.CauseRejected:
		return format.RecordDenied
	case format.CauseExpired:
		return format.RecordExpired
	}
	return format.RecordRefused
}

var (
	errRemoved      = refuse(format.CausePrecondition, "this agent's identity was removed")
	errChanged      = refuse(format.CausePrecondition, "configuration changed; retry the request")
	errAuditBacklog = refuse(format.CausePrecondition, "the Perimeter cannot write its audit log; requests are refused until storage recovers")
	errRejected     = refuse(format.CauseRejected, "this request was denied")
	errExpired      = refuse(format.CauseExpired, "waiting for approval in the Perimeter timed out")
)

var errNoAccess = errors.New("key has no agent access")

const (
	approvalWait = 2 * time.Minute
	// A stream forgets its oldest allowed event beyond this many.
	maxStreamEvents = 256
)

type stream struct {
	fingerprint, connection string
	name                    string
	perMessage              bool
	valid                   func() bool
	opened                  *request
	allowed                 []*request
	// Set on a session of the owner socket, which a console polls.
	console bool
}

// The perimeter connection is built in, so it never changes.
func perimeterStream(fingerprint, name string) *stream {
	return &stream{fingerprint: fingerprint, connection: config.PerimeterConnection, name: name, valid: func() bool { return true }}
}

// An identity's calls on the Perimeter's own API are decided on its connection's stream.
func identityCaller(a *stream) caller {
	return caller{Name: a.name, Key: a.fingerprint, Session: a.fingerprint, Stream: a}
}

type request struct {
	kind     string
	event    facts.Event
	known    *requestFacts
	label    format.Label
	approved []string
	// The rules the last decision applied. One with uses applies while used reports fewer, or once the request has paid for it.
	rules map[string]config.Rule
	used  func(rule string) int
	paid  []string
	// Set while the request is authorized, so each decision reads the current label and use counts.
	live bool
	// The event decoded once for authorizing; a recheck decodes it again.
	observed *facts.Observation
	invalid  error
}

func (req *request) observation() (facts.Observation, error) {
	if req.observed != nil {
		return *req.observed, req.invalid
	}
	return req.event.Decode()
}

type requestFacts struct {
	Scope      map[string]any   `json:"-"`
	Version    int              `json:"version"`
	Kind       string           `json:"kind"`
	Principal  facts.Principal  `json:"principal"`
	Service    string           `json:"service"`
	Connection string           `json:"connection"`
	Operation  *facts.Operation `json:"operation"`
	Parameters map[string]any   `json:"parameters"`
	Label      format.Label     `json:"label"`
	Flow       connections.Flow `json:"flow"`
	Title      string           `json:"title"`
	Details    any              `json:"details"`
	// Parameters that are values within Details, which an audit line holds only there.
	Shared map[string]string `json:"-"`
}

// A request with no scope of its own is scoped by all its parameters.
func (f *requestFacts) scope() map[string]any {
	if f.Scope == nil {
		return f.Parameters
	}
	return f.Scope
}

// The parameters and details enter the policy as decoded, without another encoding.
func (f requestFacts) input() (map[string]any, error) {
	parameters, details := f.Parameters, f.Details
	f.Parameters, f.Details = nil, nil
	in, err := facts.JSON[map[string]any](f)
	if err == nil {
		in["parameters"], in["details"] = parameters, details
	}
	return in, err
}

func (st *settings) latticesOn() bool { return st.Lattices.Confidentiality || st.Lattices.Integrity }

func (st *settings) eventFacts(connection string, o facts.Observation, err error) (requestFacts, *refusal) {
	if connection == config.PerimeterConnection && err == nil {
		return *st.callFacts(o), nil
	}
	c := st.connections[connection]
	if c != nil && err == nil {
		return st.observationFacts(connection, o, c.Flow)
	}
	f := requestFacts{Parameters: o.Parameters, Scope: o.Scope, Title: o.Title, Details: o.Details, Shared: o.Shared}
	if c == nil {
		return f, errChanged
	}
	return f, refuse(format.CauseInvalid, err.Error())
}

func (st *settings) observationFacts(connection string, o facts.Observation, flow func(facts.Observation) connections.Flow) (requestFacts, *refusal) {
	f := requestFacts{Parameters: o.Parameters, Scope: o.Scope, Title: o.Title, Details: o.Details, Shared: o.Shared, Flow: flow(o)}
	// An operation with no effects would skip every access setting.
	if o.Operation != nil && o.Operation.Effects != nil && !config.ValidEffects(o.Operation.Effects) {
		return f, refuse(format.CauseInvalid, "an operation's effects must be one or more effects of the vocabulary")
	}
	actions := st.Preset(connection).Catalog
	if o.Operation != nil {
		f.Operation = actions.Resolve(o.Operation.ID, o.Operation.Action, o.Operation.Effects)
	}
	return f, nil
}

// The rules returned are those the decision applied; deciding leaves req as it was, so rechecks may run at once.
func (st *settings) decide(ctx context.Context, p facts.Principal, connection string, req *request) (*record, map[string]config.Rule, *refusal) {
	var f requestFacts
	var refused *refusal
	if req.known != nil {
		f = *req.known
	} else {
		o, err := req.observation()
		f, refused = st.eventFacts(connection, o, err)
	}
	st.completeFacts(&f, p, connection, req.kind, req.label)
	if refused != nil {
		f.Operation = nil
		return &record{facts: &f, Scope: f.Scope}, nil, refused
	}
	in, err := f.input()
	if err != nil {
		return nil, nil, refuse(format.CauseInvalid, err.Error())
	}
	r := &record{facts: &f, Scope: f.Scope}
	conn, _ := st.Connection(connection)
	rules := st.LiveRules(p.Name, connection)
	maps.DeleteFunc(rules, func(id string, r config.Rule) bool {
		spent := r.Uses != 0 && !slices.Contains(req.paid, id) && (req.used == nil || req.used(id) >= r.Uses)
		return spent || !r.Covers(f.Operation, f.scope(), f.Parameters)
	})
	approved := slices.Clone(req.approved)
	for _, r := range rules {
		approved = append(approved, gapIDs(r.Requirements)...)
	}
	input := config.DecisionInput{
		Facts: in,
		Authorization: config.AuthorizationInput{Modes: st.EffectModes(p.Name, p.Groups, connection, f.Operation, req.kind, rules),
			Approved: approved},
		Connection: config.ConnectionInput{Returns: conn.Returns(), SendsTo: conn.Sends,
			Private: append([]string{}, conn.PolicyOptions.Private...), Resources: append([]string{}, st.Preset(connection).PublicScope...)},
	}
	d, err := st.policy.Decide(ctx, input)
	if err != nil {
		return r, rules, cmp.Or(precondition(ctx.Err()), refuse(format.CauseDenied, err.Error()))
	}
	r.Decision = &d
	return r, rules, nil
}

func (st *settings) completeFacts(f *requestFacts, p facts.Principal, connection, kind string, label format.Label) {
	f.Version, f.Kind = config.FactsVersion, kind
	conn, _ := st.Connection(connection)
	f.Service, f.Connection = conn.Preset, connection
	f.Principal, f.Label = p, label
	if f.Parameters == nil {
		f.Parameters = map[string]any{}
	}
}

func (st *settings) evaluate(ctx context.Context, p facts.Principal, label format.Label, connection, kind string, f *requestFacts) (*config.Decision, *refusal) {
	r, _, refused := st.decide(ctx, p, connection, &request{kind: kind, known: f, label: label, approved: []string{}})
	if refused != nil {
		return nil, refused
	}
	return r.Decision, nil
}

func (st *settings) wouldAllow(p facts.Principal, label format.Label, c facts.Observation) *config.Decision {
	d, refused := st.evaluate(context.Background(), p, label, config.PerimeterConnection, config.KindOperation, st.callFacts(c))
	if refused != nil || d.Outcome != config.OutcomeAllow {
		return nil
	}
	return d
}

func (s held) label(name string) format.Label {
	if l, ok := s.doc.Labels[name]; ok {
		return l
	}
	return config.InitialLabel
}

// The policy decides with the lock released, and again if the state it decided on changed meanwhile.
func (s held) decideRequest(ctx context.Context, a *stream, req *request) (*record, map[string]config.Rule, *refusal) {
	for {
		p, ok := s.identities.Lookup(a.fingerprint)
		if !ok || p.Name != a.name {
			return nil, nil, errRemoved
		}
		if !a.valid() {
			return nil, nil, errChanged
		}
		if req.live {
			used := s.doc.Used[a.name]
			req.label, req.used = s.label(a.name), func(rule string) int { return used[rule] }
		}
		st, generation := s.settings.Load(), s.doc.Generation
		var r *record
		var rules map[string]config.Rule
		var refused *refusal
		s.unlocked(func() { r, rules, refused = st.decide(ctx, p, a.connection, req) })
		s.awaitSaves()
		if st == s.settings.Load() && generation == s.doc.Generation {
			return r, rules, refused
		}
	}
}

func (s held) authorize(ctx context.Context, a *stream, req *request) *refusal {
	r, refused := s.decideUntilAnswered(ctx, a, req)
	if r == nil {
		return refused
	}
	if refused == nil {
		refused = precondition(s.relabel(ctx, a.name, *r.Decision.Next, a, s.charge(a.name, req)))
	}
	s.settleRecord(r, refused)
	return refused
}

// An allowed request uses each rule with uses that applied to it once, and a recheck of it uses none.
func (s held) charge(name string, req *request) (used map[string]int) {
	req.live, req.used = false, nil
	for id, r := range req.rules {
		if r.Uses != 0 && !slices.Contains(req.paid, id) {
			if used == nil {
				used = map[string]int{}
				maps.Copy(used, s.doc.Used[name])
			}
			used[id]++
			req.paid = append(req.paid, id)
		}
	}
	return used
}

// The deadline runs from when the gaps last changed, so it holds while they do not.
func (s held) decideUntilAnswered(ctx context.Context, a *stream, req *request) (*record, *refusal) {
	req.approved, req.live = []string{}, true
	var r *record
	var asked []string
	for {
		if err := ctx.Err(); err != nil {
			return r, precondition(err)
		}
		if s.audit.Backlogged() {
			return r, errAuditBacklog
		}
		next, rules, refused := s.decideRequest(ctx, a, req)
		if next == nil {
			return r, refused
		}
		if r == nil {
			r = s.addRecord(next)
		}
		r.facts, r.Decision, r.Scope, req.rules = next.facts, next.Decision, next.Scope, rules
		if refused != nil {
			return r, refused
		}
		switch r.Decision.Outcome {
		case config.OutcomeAllow:
			return r, nil
		case config.OutcomeDeny:
			return r, refuse(format.CauseDenied, r.Decision.Reasons...)
		}
		gaps := gapIDs(r.Decision.Gaps)
		fresh := !slices.Equal(gaps, asked)
		if fresh {
			asked, r.Expires = gaps, time.Now().Add(approvalWait)
		}
		approved, refused := s.awaitAnswer(ctx, r, fresh)
		if refused != nil {
			return r, refused
		}
		// An answer waives exactly the gaps it was given; a later decision can still deny.
		if approved {
			req.approved = append(req.approved, gaps...)
		}
	}
}

func gapIDs(gaps []config.Requirement) []string {
	ids := make([]string, len(gaps))
	for i, gap := range gaps {
		ids[i] = gap.ID
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

func (s held) awaitAnswer(ctx context.Context, r *record, fresh bool) (bool, *refusal) {
	if fresh {
		s.announce(r)
	}
	r.take()
	// Only its own answers, or a change to the state it was decided on, can change a decision.
	answered, generation, expired := len(r.Reviews), s.doc.Generation, false
	for !expired && len(r.Reviews) == answered && s.doc.Generation == generation && ctx.Err() == nil {
		expired = s.records.Wait(ctx, r.Expires)
	}
	if err := ctx.Err(); err != nil {
		return false, precondition(err)
	}
	answers := r.Reviews[answered:]
	switch {
	case slices.ContainsFunc(answers, func(review Review) bool { return review.Choice == answerDeny }):
		return false, errRejected
	case len(answers) != 0:
		return true, nil
	case expired:
		return false, errExpired
	}
	return false, nil
}

func (s *state) admit(ctx context.Context, p facts.Principal, opening core.Request) (core.Watch, error) {
	a := &stream{fingerprint: p.Key, name: p.Name, connection: opening.Connection, valid: opening.Valid}
	req := &request{kind: config.KindAdmission, known: &requestFacts{
		Title:      "Open " + opening.Connection,
		Parameters: map[string]any{"host": opening.Target.Host, "port": opening.Target.Port},
		Details:    map[string]any{opening.Target.Network: map[string]any{"host": opening.Target.Host, "port": opening.Target.Port}},
	}}
	var refused *refusal
	s.locked(func(h held) {
		if c := h.settings.Load().connections[opening.Connection]; c != nil {
			a.perMessage = c.PerMessage
		}
		refused = h.authorize(ctx, a, req)
		a.opened = req
	})
	if refused != nil {
		return nil, refused
	}
	return func(ctx context.Context, end func()) (gate connector.Gate, ok bool) {
		s.locked(func(h held) {
			if ok = h.recheck(a); !ok {
				return
			}
			h.admissions.Hold(ctx, a, end)
			gate = func(op context.Context, event facts.Event) error { return s.authorizeOperation(op, ctx, a, event) }
		})
		return gate, ok
	}, nil
}

// An allowed operation is remembered, for rechecks, until op ends.
func (s *state) authorizeOperation(op, connected context.Context, a *stream, event facts.Event) error {
	if err := connected.Err(); err != nil {
		return precondition(err)
	}
	ctx, cancel := netx.Bind(op, connected)
	defer cancel()
	if err := s.events.Acquire(ctx, int64(len(event))); err != nil {
		return precondition(err)
	}
	defer s.events.Release(int64(len(event)))
	o, invalid := event.Decode()
	req := &request{kind: config.KindOperation, event: event, observed: &o, invalid: invalid}
	var refused *refusal
	s.locked(func(h held) {
		if refused = h.authorize(ctx, a, req); refused == nil {
			req.observed = nil
			a.remember(req)
			context.AfterFunc(op, func() { s.locked(func(held) { a.forget(req) }) })
		}
	})
	if refused != nil {
		return refused
	}
	return nil
}

// A console's read that is allowed outright and leaves the label as it is goes unrecorded.
func (s held) quiet(a *stream, d *config.Decision) bool {
	l := s.label(a.name)
	return a.console && d.Outcome == config.OutcomeAllow && d.Next.Trust == l.Trust && d.Next.Audience == l.Audience
}

func (s *state) quietRead(ctx context.Context, a *stream, call facts.Observation) (quiet bool) {
	if !a.console || s.settings.Load().mutates(call) {
		return false
	}
	s.locked(func(h held) {
		req := &request{kind: config.KindOperation, event: facts.Capture(call, nil), label: h.label(a.name), approved: []string{}}
		r, _, refused := h.decideRequest(ctx, a, req)
		if quiet = refused == nil && h.quiet(a, r.Decision); quiet {
			a.remember(req)
		}
	})
	return quiet
}

// A repeated event is rechecked once, with every approval it was allowed with.
func (a *stream) remember(req *request) {
	if i := slices.IndexFunc(a.allowed, func(g *request) bool { return bytes.Equal(g.event, req.event) }); i >= 0 {
		req.approved = slices.Compact(slices.Sorted(slices.Values(append(req.approved, a.allowed[i].approved...))))
		a.allowed = slices.Delete(a.allowed, i, i+1)
	}
	if a.allowed = append(a.allowed, req); len(a.allowed) > maxStreamEvents {
		a.allowed = slices.Delete(a.allowed, 0, 1)
	}
}

func (a *stream) forget(req *request) {
	a.allowed = slices.DeleteFunc(a.allowed, func(g *request) bool { return g == req })
}

// Requests keep the label they were allowed under; a removed identity or connection ends the stream without a revoked record.
func (s held) recheck(a *stream) bool {
	for _, req := range slices.Concat([]*request{a.opened}, a.allowed) {
		// A connection's session on the Perimeter's API opens with no admission.
		if req == nil {
			continue
		}
		r, _, refused := s.decideRequest(context.Background(), a, req)
		switch {
		case refused == nil && r.Decision.Outcome == config.OutcomeAllow:
			continue
		case r != nil && (refused == nil || refused.Cause != format.CausePrecondition):
			s.revokeRecord(r, refused)
		}
		return false
	}
	return true
}

// Commits name's label, and its use counts when used is set.
func (s held) relabel(ctx context.Context, name string, l format.Label, source *stream, used map[string]int) error {
	s.awaitSaves()
	old := s.label(name)
	relabeled := old.Trust != l.Trust || old.Audience != l.Audience
	if !relabeled && used == nil {
		return nil
	}
	next := s.doc
	if relabeled {
		next.Labels = maps.Clone(next.Labels)
		next.Labels[name] = l
	}
	if used != nil {
		next.Used = map[string]map[string]int{}
		maps.Copy(next.Used, s.doc.Used)
		next.Used[name] = used
	}
	if err := s.commitUnlocked(ctx, next); err != nil || !relabeled {
		return err
	}
	s.records.Notify()
	if source != nil && !s.settings.Load().latticesOn() {
		return nil
	}
	s.admissions.Recheck(func(a *stream) bool {
		unaffected := a.name != name || a.connection == config.PerimeterConnection
		gated := source != nil && a.perMessage
		return unaffected || a == source || gated
	})
	return nil
}

// Rechecked like a stream's admission, so a settings change that refuses routes.publish ends the hold.
func (s *state) holdRoutes(ctx context.Context, fingerprint string) (context.Context, context.CancelFunc, bool) {
	routed, release, ok := s.identities.Hold(context.WithoutCancel(ctx), fingerprint)
	if !ok {
		return nil, nil, false
	}
	wait, stop := netx.Bind(ctx, routed)
	defer stop()
	var cancel context.CancelFunc
	s.locked(func(h held) {
		p, known := s.identities.Lookup(fingerprint)
		st := h.settings.Load()
		if ok = known && st != nil; !ok {
			return
		}
		a := perimeterStream(fingerprint, p.Name)
		a.opened = &request{kind: config.KindOperation, known: st.callFacts(perimeterCall(config.RoutesPublish, nil))}
		if ok = h.authorize(wait, a, a.opened) == nil; ok {
			routed, cancel = context.WithCancel(routed)
			h.admissions.Hold(routed, a, cancel)
		}
	})
	if !ok {
		release()
		return nil, nil, false
	}
	return routed, func() { cancel(); release() }, true
}

func (s held) recheckAll() {
	s.admissions.Recheck(s.recheck)
	s.records.Notify()
}
