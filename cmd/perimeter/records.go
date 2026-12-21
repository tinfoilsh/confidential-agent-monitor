package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/config"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/connections"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/format"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/migrate"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"github.com/tinfoilsh/confidential-agent-monitor/core/tomledit"
	"gocloud.dev/gcerrors"
)

const (
	answerOnce = "once"
	answerSave = "save"
	answerDeny = "deny"

	maxRecords           = 1000
	maxAllowFor          = 3 * 24 * time.Hour
	maxReasonBytes       = 4096
	maxSummaryTitleBytes = 512
	maxSummaryNames      = 16
	maxSummaryNameBytes  = 256
	auditPrefix          = "audit/"
)

var (
	errRecordGone  = httpError{errors.New("this request is no longer in the activity log"), http.StatusNotFound}
	errNoAgent     = httpError{errRemoved, http.StatusForbidden}
	errAnswerStale = httpError{errors.New("the request changed; review it again"), http.StatusConflict}
	errBeyond      = httpError{errors.New("only what your own access allows outright can be approved"), http.StatusForbidden}
)

type Answer struct {
	Choice string   `json:"decision"`
	Reason string   `json:"reason,omitempty"`
	Gaps   []string `json:"gaps,omitempty"`
	// A saved rule with minutes expires after them.
	Minutes int `json:"minutes,omitempty"`
	// What a saved rule covers instead of requests like this one: one of the request's covers.
	Cover *config.Cover `json:"cover,omitempty"`
}

type Review struct {
	By string `json:"by"`
	Answer
	Time time.Time `json:"time"`
}

type record struct {
	ID       string             `json:"id"`
	State    format.RecordState `json:"state"`
	Time     time.Time          `json:"time"`
	Expires  time.Time          `json:"expires,omitzero"`
	Facts    json.RawMessage    `json:"facts"`
	Decision *config.Decision   `json:"decision,omitempty"`
	Refusal  *refusal           `json:"refusal,omitempty"`
	Scope    map[string]any     `json:"scope"`
	Reviews  []Review           `json:"reviews,omitempty"`
	Changes  []tomledit.Change  `json:"changes,omitempty"`
	Minutes  int                `json:"minutes,omitempty"`
	Covers   []config.Cover     `json:"covers,omitempty"`

	// The facts while the record is live; encoded once, when it is audited.
	facts *config.Facts
	// Once audited, a record keeps only its summary; its audit segment holds the facts.
	segment string
	summary config.Facts
	// Closed once the request waiting on the record has taken its answers.
	taken chan struct{}
}

type savedAnswer struct {
	record *record
	review Review
}

type recordSummary struct {
	ID      string             `json:"id"`
	State   format.RecordState `json:"state"`
	Time    time.Time          `json:"time"`
	Expires time.Time          `json:"expires,omitzero"`
	Summary bool               `json:"summary"`
	Reviews []Review           `json:"reviews,omitempty"`
	Segment string             `json:"segment,omitempty"`
	Facts   config.Facts       `json:"facts"`
}

func (r *record) summaryFacts() (f config.Facts) {
	switch {
	case r.facts != nil:
		f = *r.facts
	case r.segment != "":
		return r.summary
	default:
		_ = json.Unmarshal(r.Facts, &f)
	}
	f.Scope, f.Parameters, f.Details, f.Shared = nil, nil, nil, nil
	f.Resources = summaryResources(f.Resources)
	return f
}

// A summary names a few short resources for the console to suggest; it counts the rest as unnamed, so that access judged
// on it is never raised for them.
func summaryResources(resources map[string]config.ResourceGroup) map[string]config.ResourceGroup {
	summary, left := map[string]config.ResourceGroup{}, maxSummaryNames
	keep := func(names []string) (kept []string) {
		for _, name := range names {
			if left > 0 && len(name) <= maxSummaryNameBytes {
				kept, left = append(kept, name), left-1
			}
		}
		return kept
	}
	for _, kind := range slices.Sorted(maps.Keys(resources)) {
		g := resources[kind]
		names, private := keep(g.Names), keep(g.Private)
		g.Unnamed = g.Unnamed || len(names) < len(g.Names) || len(private) < len(g.Private)
		g.Names, g.Private = names, private
		summary[kind] = g
	}
	return summary
}

func (s held) summaries(shows func(subject string) bool) []recordSummary {
	newest := []recordSummary{}
	for _, record := range slices.Backward(slices.Collect(s.records.All())) {
		if shows(record.summaryFacts().Principal.Name) {
			newest = append(newest, summarize(record))
		}
	}
	return newest
}

func summarize(r *record) recordSummary {
	v := recordSummary{ID: r.ID, State: r.State, Time: r.Time, Expires: r.Expires, Summary: true, Facts: r.summaryFacts()}
	for _, review := range r.Reviews {
		review.Reason = ""
		v.Reviews = append(v.Reviews, review)
	}
	if len(v.Facts.Title) > maxSummaryTitleBytes {
		v.Facts.Title = strings.ToValidUTF8(v.Facts.Title[:maxSummaryTitleBytes], "") + "…"
	}
	return v
}

func (s held) addRecord(r *record) *record {
	r.ID, r.Time, r.State = rand.Text(), time.Now(), format.RecordPending
	s.records.Add(r)
	return r
}

func (s held) findRecord(id string) *record {
	r, _ := s.records.Find(func(r *record) bool { return r.ID == id })
	return r
}

func (s held) announce(r *record) {
	events.Info("record", "record", summarize(r), "generation", s.doc.Generation)
	if r.State == format.RecordPending {
		s.push(r.summaryFacts())
	}
}

func (s held) settleRecord(r *record, refused *refusal) {
	r.State = format.RecordAllowed
	if refused != nil {
		r.State = refused.recordState()
	}
	switch {
	case r.State != format.RecordRefused:
	case r.Decision != nil && r.Decision.Outcome == config.OutcomeDeny:
		r.Refusal = refuse(refused.Cause)
	default:
		r.Refusal = refused
	}
	s.auditRecord(r)
}

func (s held) revokeRecord(r *record, refused *refusal) {
	s.addRecord(r)
	r.State, r.Refusal = format.RecordRevoked, refused
	s.auditRecord(r)
}

func (s held) outdateRecord(r *record) {
	r.State = format.RecordOutdated
	s.auditRecord(r)
}

// An audit line holds each shared parameter once, in the details, and a scope of all parameters as null.
type auditLine struct {
	*record
	Facts storedFacts `json:"facts"`
}

type storedFacts struct {
	*config.Facts
	Parameters map[string]any    `json:"parameters"`
	Shared     map[string]string `json:"shared,omitempty"`
}

func (s held) auditRecord(r *record) {
	r.take()
	var line []byte
	var err error
	if f := r.facts; f != nil {
		line, err = json.Marshal(auditLine{r, storedFacts{f, facts.WithoutShared(f.Parameters, f.Shared), f.Shared}})
	} else {
		line, err = json.Marshal(r)
	}
	if err != nil {
		log.Printf("audit record %s: %v", r.ID, err)
	} else {
		r.summary = r.summaryFacts()
		r.segment, r.facts, r.Facts, r.Scope = s.audit.Append(line), nil, nil, nil
	}
	s.announce(r)
}

// restore gives an audited record its live shape: shared parameters in place, and a scope of all parameters when it had none.
func (r *record) restore() error {
	var f map[string]any
	if err := facts.DecodeNumbers(r.Facts, &f); err != nil {
		return err
	}
	parameters, _ := f["parameters"].(map[string]any)
	shared, err := facts.JSON[map[string]string](f["shared"])
	if err == nil {
		parameters, err = facts.RestoreShared(parameters, f["details"], shared)
	}
	if err != nil {
		return err
	}
	if r.Scope == nil && r.Changes == nil {
		r.Scope = parameters
	}
	if shared == nil {
		return nil
	}
	delete(f, "shared")
	f["parameters"] = parameters
	r.Facts, err = json.Marshal(f)
	return err
}

func (s held) ruleChange(r *record, scope map[string]any, minutes int, cover *config.Cover) ([]tomledit.Change, error) {
	f := r.summaryFacts()
	if f.Kind == config.KindAdmission {
		return nil, errors.New("an admission cannot be saved as a rule; grant sessions with effects.session")
	}
	if f.Operation == nil || f.Operation.ID == "" {
		return nil, errors.New("a request without a known operation cannot be saved")
	}
	p, exists := s.identities.Lookup(f.Principal.Key)
	if !exists || p.Name != f.Principal.Name {
		return nil, errors.New("the requesting identity was revoked or replaced")
	}
	identity, declared := s.settings.Load().Identities[p.Name]
	if !declared {
		return nil, errors.New("an approval for a certificate that binds to no declared identity cannot be saved as a rule")
	}
	rule := config.Rule{Version: config.FactsVersion, Connection: f.Connection, Action: f.Operation.Action, Operation: f.Operation.ID,
		Scope: scope, Requirements: slices.Clone(r.Decision.Gaps)}
	switch {
	case cover != nil && !slices.ContainsFunc(s.settings.Load().RuleCovers(f), func(c config.Cover) bool { return reflect.DeepEqual(c, *cover) }):
		return nil, errors.New("a saved rule can cover only the request's connection, actions or resources")
	case cover != nil:
		rule.Cover, rule.Scope, rule.Grants = config.Cover{}, nil, []config.Cover{*cover}
	case scope == nil:
		return nil, errors.New("the request's scope is no longer available; save it again")
	}
	if minutes != 0 {
		rule.Expires = time.Now().Add(time.Duration(minutes) * time.Minute)
	}
	changes := []tomledit.Change{{Path: []string{"identities", p.Name, "rules", r.ID}, Value: rule}}
	for id, saved := range identity.Rules {
		if saved.Expired() {
			changes = append(changes, tomledit.Change{Path: []string{"identities", p.Name, "rules", id}, Delete: true})
		}
	}
	return changes, nil
}

// The owner holds everything; anyone else what their access allows outright without rules.
func (s held) holds(c caller, f config.Facts) bool {
	if c.Name == config.OwnerName {
		return true
	}
	p, known := s.identities.Lookup(c.Key)
	f.Principal = p
	modes := s.settings.Load().HeldModes(f, nil)
	return known && !slices.ContainsFunc(slices.Collect(maps.Values(modes)), func(m config.Setting) bool { return m.Mode != config.ModeAllow })
}

func (s held) findAnswerable(id string, input Answer, revision uint64) (*record, error) {
	if revision != s.doc.Revision {
		return nil, errPolicyConflict
	}
	if len(input.Reason) > maxReasonBytes {
		return nil, fmt.Errorf("a reason must be at most %d bytes", maxReasonBytes)
	}
	if input.Minutes < 0 || input.Minutes > int(maxAllowFor/time.Minute) || input.Minutes != 0 && input.Choice != answerSave {
		return nil, fmt.Errorf("only a saved rule can expire, after at most %v", maxAllowFor)
	}
	r := s.findRecord(id)
	if r == nil {
		return nil, fmt.Errorf("no request %s", id)
	}
	if r.State != format.RecordPending && !(r.State == format.RecordExpired && input.Choice == answerSave) {
		return nil, fmt.Errorf("request %s is %s", id, r.State)
	}
	// An approval waives exactly the gaps its answerer saw, never ones a re-decision added since.
	seen := slices.Compact(slices.Sorted(slices.Values(input.Gaps)))
	if input.Choice != answerDeny && r.Decision != nil && r.Decision.Outcome == config.OutcomeAsk && !slices.Equal(seen, gapIDs(r.Decision.Gaps)) {
		return nil, errAnswerStale
	}
	return r, nil
}

func (s held) appendReview(r *record, review Review) {
	review.Time = time.Now()
	r.Reviews = append(r.Reviews, review)
	if r.State == format.RecordPending && r.taken == nil {
		r.taken = make(chan struct{})
	}
	s.records.Notify()
}

// A proposal leaves pending at once, before the settings it applied could outdate it.
func (s held) appendSavedReview(r *record, review Review) {
	if r.Changes != nil {
		r.State = format.RecordAllowed
	}
	s.appendReview(r, review)
}

func (r *record) take() {
	if r.taken != nil {
		close(r.taken)
		r.taken = nil
	}
}

// An answer's view waits for its request to take it, so the request no longer shows as pending.
func (s *state) awaitTaken(ctx context.Context, id string) {
	var taken chan struct{}
	s.locked(func(h held) {
		if r := h.findRecord(id); r != nil {
			taken = r.taken
		}
	})
	if taken == nil {
		return
	}
	select {
	case <-taken:
	case <-ctx.Done():
	}
}

func (s *state) answerRequest(ctx context.Context, id string, input Answer, revision uint64) error {
	input.Reason = strings.TrimSpace(input.Reason)
	c, _ := callerFrom(ctx)
	var applies bool
	var segment string
	s.locked(func(h held) {
		r := h.findRecord(id)
		applies = input.Choice == answerSave || input.Choice == answerOnce && r != nil && r.Changes != nil
		if r != nil {
			segment = r.segment
		}
	})
	// An audited request's scope is read back from its audit segment.
	var audited map[string]any
	if input.Choice == answerSave && segment != "" {
		r, err := s.readAuditRecord(ctx, segment, id)
		if err != nil {
			return err
		}
		audited = r.Scope
	}
	review := Review{By: c.Name, Answer: input}
	if applies {
		saved := &savedAnswer{review: review}
		err := s.writeSettings(ctx, settingsWrite{derive: func(h held) ([]tomledit.Change, error) {
			r, err := h.findAnswerable(id, input, revision)
			if err != nil {
				return nil, err
			}
			saved.record = r
			if input.Choice != answerSave {
				changes := slices.Clone(r.Changes)
				for i, change := range changes {
					// A proposed rule lasts its minutes from the approval.
					if rule, ok := change.Value.(config.Rule); ok {
						rule.Expires = time.Now().Add(time.Duration(r.Minutes) * time.Minute)
						changes[i].Value = rule
					}
				}
				return changes, nil
			}
			scope := audited
			if r.facts != nil {
				scope = r.facts.RuleScope()
			}
			return h.ruleChange(r, scope, input.Minutes, input.Cover)
		}, check: func(h held) error {
			current, err := h.findAnswerable(id, input, revision)
			if err == nil && current != saved.record {
				return errRecordGone
			}
			return err
		}, saved: saved})
		if err == nil && saved.record.Changes != nil {
			s.locked(func(h held) { h.settleRecord(saved.record, nil) })
		}
		return err
	}
	var err error
	s.locked(func(h held) {
		var r *record
		if r, err = h.findAnswerable(id, input, revision); err != nil {
			return
		}
		if input.Choice == answerOnce && !h.holds(c, r.summaryFacts()) {
			err = errBeyond
			return
		}
		h.appendReview(r, review)
		if r.Changes != nil {
			h.settleRecord(r, errRejected)
		}
	})
	return err
}

type auditPage struct {
	Records []recordSummary `json:"records"`
	Next    string          `json:"next,omitempty"`
}

func (s *state) readAuditPage(ctx context.Context, before string, shows func(subject string) bool) (auditPage, error) {
	live := map[string]bool{}
	s.locked(func(h held) {
		for r := range h.records.All() {
			live[r.ID] = true
		}
	})
	page := auditPage{Records: []recordSummary{}}
	var err, malformed error
	page.Next, err = s.audit.Page(ctx, before, func(segment string, line []byte) bool {
		r, err := decodeRecord(line)
		malformed = cmp.Or(malformed, err)
		if err != nil || live[r.ID] || !shows(r.summaryFacts().Principal.Name) {
			return false
		}
		summary := summarize(r)
		summary.Segment = segment
		page.Records = append(page.Records, summary)
		return true
	})
	return page, cmp.Or(err, malformed)
}

func (s *state) readAuditRecord(ctx context.Context, segment, id string) (*record, error) {
	lines, err := s.audit.Read(ctx, segment)
	if gcerrors.Code(err) == gcerrors.NotFound {
		return nil, errRecordGone
	}
	if err != nil {
		return nil, err
	}
	for _, line := range lines {
		r, err := decodeRecord(line)
		if err != nil {
			return nil, err
		}
		if r.ID == id {
			return r, r.restore()
		}
	}
	return nil, errRecordGone
}

func decodeRecord(line []byte) (*record, error) {
	line, err := migrate.Record(line)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.UseNumber()
	r := new(record)
	return r, decoder.Decode(r)
}

const maxPolicyProposals = 32

// An identity cannot tell a missing record from one it may not see.
var errRecordHidden = httpError{errors.New("this identity may not see this request"), http.StatusForbidden}

func (m adminMount) missingRecordError() error {
	if m.isOwner {
		return errRecordGone
	}
	return errRecordHidden
}

func subjectReadCalls(action string, find func(*state, *http.Request) (string, error)) routeCalls {
	return func(m adminMount, r *http.Request, _ any) ([]facts.Observation, error) {
		if m.accessOff(r, action) {
			return []facts.Observation{perimeterCall(action, nil)}, nil
		}
		subject, err := find(m.state, r)
		if errors.Is(err, errRecordGone) {
			err = m.missingRecordError()
		}
		if err != nil {
			return nil, err
		}
		return []facts.Observation{perimeterCall(action, map[string]any{"subject": subject})}, nil
	}
}

func pendingRecordSubject(s *state, r *http.Request) (subject string, err error) {
	err = errRecordGone
	s.locked(func(h held) {
		if record := h.findRecord(r.PathValue("id")); record != nil {
			subject, err = record.summaryFacts().Principal.Name, nil
		}
	})
	return subject, err
}

func auditRecordSubject(s *state, r *http.Request) (string, error) {
	record, err := s.readAuditRecord(r.Context(), r.PathValue("segment"), r.PathValue("id"))
	if err != nil {
		return "", err
	}
	return record.summaryFacts().Principal.Name, nil
}

type disclosure struct {
	st        *settings
	p         facts.Principal
	label     format.Label
	action    string
	decisions map[string]*config.Decision
}

func (m adminMount) newDisclosure(s held, r *http.Request, action string) (*disclosure, error) {
	c, _ := callerFrom(r.Context())
	// Decided only so that the refusal is recorded; any other identity is filtered per subject.
	if m.accessOff(r, action) {
		if refused := s.authorize(r.Context(), c.Stream, &request{kind: config.KindOperation, known: s.settings.Load().callFacts(perimeterCall(action, nil))}); refused != nil {
			return nil, refused
		}
	}
	p, known := s.identities.Lookup(c.Key)
	if !known || p.Name != c.Name {
		return nil, errNoAgent
	}
	if s.audit.Backlogged() {
		return nil, errAuditBacklog
	}
	return &disclosure{st: s.settings.Load(), p: p, label: s.label(p.Name), action: action, decisions: map[string]*config.Decision{}}, nil
}

func (d *disclosure) shows(subject string) bool {
	if d == nil {
		return true
	}
	read, decided := d.decisions[subject]
	if !decided {
		read = d.st.wouldAllow(d.p, d.label, perimeterCall(d.action, map[string]any{"subject": subject}))
		d.decisions[subject] = read
	}
	return read != nil
}

func (d *disclosure) audit(ctx context.Context, h held) error {
	if d == nil {
		return nil
	}
	disclosed, next := []string{}, h.label(d.p.Name)
	var decision *config.Decision
	for _, subject := range slices.Sorted(maps.Keys(d.decisions)) {
		if read := d.decisions[subject]; read != nil {
			disclosed, next = append(disclosed, subject), config.Meet(next, *read.Next)
			decision = &config.Decision{Outcome: config.OutcomeAllow, SendsTo: read.SendsTo}
		}
	}
	if decision == nil {
		return nil
	}
	decision.Next = &next
	f := d.st.callFacts(perimeterCall(d.action, map[string]any{"subjects": disclosed}))
	d.st.completeFacts(f, d.p, config.PerimeterConnection, config.KindOperation, d.label)
	c, _ := callerFrom(ctx)
	if !h.quiet(c.Stream, decision) {
		r := h.addRecord(&record{facts: f, Decision: decision, Scope: f.Scope})
		refused := precondition(h.relabel(ctx, d.p.Name, next, perimeterStream(d.p.Key, d.p.Name)))
		h.settleRecord(r, refused)
		if refused != nil {
			return refused
		}
	}
	// Each subject is rechecked as the read the filter decided for it.
	for _, subject := range disclosed {
		read := facts.Capture(perimeterCall(d.action, map[string]any{"subject": subject}), nil)
		h.remember(ctx, c.Stream, &request{kind: config.KindOperation, event: read, label: d.label, approved: []string{}})
	}
	return nil
}

type proposalReceipt struct {
	ID         string             `json:"id"`
	State      format.RecordState `json:"state"`
	Connection string             `json:"connection"`
}

func receipt(r *record) proposalReceipt {
	return proposalReceipt{ID: r.ID, State: r.State, Connection: r.summaryFacts().Connection}
}

func (s *state) draftProposal(st *settings, source string, p facts.Principal, target, reason string, changes []tomledit.Change, others bool) (string, *config.Config, json.RawMessage, error) {
	if current, ok := s.identities.Lookup(p.Key); !ok || !current.Same(p) {
		return "", nil, nil, errNoAgent
	}
	if _, err := config.ProposalChanges(p, changes, others); err != nil {
		return "", nil, nil, err
	}
	candidate, cfg, _, _, err := st.Edit(source, changes, s.presetLoader(s.life, s.sealer), connections.Operations)
	if err == nil && candidate == source {
		err = errors.New("proposal does not change policy")
	}
	for _, change := range changes {
		// Judged with the proposal applied, so a rule may come with the connection it covers.
		if r, ok := change.Value.(config.Rule); ok && err == nil {
			if reason := cfg.Staleness(r.Fold()); reason != "" {
				err = errors.New(reason)
			}
		}
	}
	if err != nil {
		return "", nil, nil, err
	}
	raw, err := json.Marshal(config.Facts{Version: config.FactsVersion, Principal: p, Connection: target,
		Service: "policy-proposal", Title: reason, Parameters: map[string]any{},
		Details: map[string]any{"policy": policyDiff{SourceDiff: sourceDiff(source, candidate)}}})
	return candidate, cfg, raw, err
}

func (s held) mayProposeOthers(st *settings, p facts.Principal) bool {
	return st.wouldAllow(p, s.label(p.Name), perimeterCall(config.ProposalsOthers, nil)) != nil
}

func (s *state) proposePolicy(ctx context.Context, fingerprint string, input config.Proposal) ([]proposalReceipt, error) {
	reason := strings.TrimSpace(input.Reason)
	input.Reason = reason
	if reason == "" || len(reason) > maxReasonBytes {
		return nil, fmt.Errorf("proposal needs a reason of 1-%d bytes", maxReasonBytes)
	}
	if (input.Rules != nil) != (input.Minutes != 0) || input.Minutes < 0 || input.Minutes > int(maxAllowFor/time.Minute) {
		return nil, fmt.Errorf("proposed rules, and only they, need minutes of at most %v", maxAllowFor)
	}
	if policyFile != "" {
		return nil, errPolicyFile
	}
	return writeLocked(s, func(base format.Document, before *settings) ([]proposalReceipt, error) {
		p, known := s.identities.Lookup(fingerprint)
		if !known {
			return nil, errNoAgent
		}
		changes, err := input.ParseChanges(before.Config, p.Name)
		if err != nil {
			return nil, err
		}
		var others bool
		s.locked(func(h held) { others = h.mayProposeOthers(before, p) })
		groups, err := config.ProposalChanges(p, changes, others)
		if err != nil {
			return nil, err
		}
		// One rule holds all that was asked for, so everything proposed with it is approved as one.
		if input.Rules != nil {
			groups = map[string][]tomledit.Change{strings.Join(slices.Sorted(maps.Keys(groups)), ", "): changes}
		}
		var proposals []*record
		for _, target := range slices.Sorted(maps.Keys(groups)) {
			candidate, cfg, raw, err := s.draftProposal(before, base.Policy, p, target, reason, groups[target], others)
			if err == nil {
				_, err = s.prepareSettings(ctx, cfg, candidate, rebuildAll, nil, before.authority, before.hostKey)
			}
			if err != nil {
				return nil, fmt.Errorf("connection %s: %w", target, err)
			}
			proposals = append(proposals, &record{Changes: groups[target], Facts: raw, Minutes: input.Minutes})
		}

		var receipts []proposalReceipt
		var tooMany error
		s.locked(func(h held) {
			var replaced []*record
			pending := len(proposals)
			for r := range h.records.All() {
				if r.State != format.RecordPending || r.Changes == nil {
					continue
				}
				f := r.summaryFacts()
				if _, again := groups[f.Connection]; again && f.Principal.Same(p) {
					replaced = append(replaced, r)
				} else {
					pending++
				}
			}
			if pending > maxPolicyProposals {
				tooMany = errors.New("too many pending policy proposals")
				return
			}
			for _, r := range replaced {
				h.outdateRecord(r)
			}
			receipts = make([]proposalReceipt, 0, len(proposals))
			for _, proposal := range proposals {
				h.announce(h.addRecord(proposal))
				receipts = append(receipts, receipt(proposal))
			}
		})
		return receipts, tooMany
	})
}
