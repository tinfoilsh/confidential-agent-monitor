package main

import (
	"context"
	"fmt"
	"net/http"

	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/config"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
)

type explanation struct {
	Resolved config.Resolved           `json:"resolved"`
	Modes    map[string]config.Setting `json:"modes,omitempty"`
	Decision *config.Decision          `json:"decision,omitempty"`
}

func (s held) explain(ctx context.Context, st *settings, p facts.Principal, connection, action string, parameters map[string]any) (explanation, error) {
	if _, ok := st.Connection(connection); !ok {
		return explanation{}, httpError{fmt.Errorf("no connection %s", connection), http.StatusNotFound}
	}
	e := explanation{Resolved: st.Resolve(p.Name, p.Groups, connection)}
	if action == "" {
		return e, nil
	}
	kind, f := config.KindOperation, &requestFacts{Parameters: parameters}
	switch action {
	case config.KindAdmission:
		kind = config.KindAdmission
	case config.EffectUnknown:
	default:
		if f.Operation = st.ResolveAction(connection, action); f.Operation == nil {
			return explanation{}, fmt.Errorf("action %s has no effects on connection %s", action, connection)
		}
	}
	d, refused := st.evaluate(ctx, p, s.label(p.Name), connection, kind, f)
	if refused != nil {
		return explanation{}, refused
	}
	e.Modes, e.Decision = st.EffectModes(p.Name, p.Groups, connection, f.Operation, kind), d
	return e, nil
}

func (st *settings) declaredPrincipal(name string) facts.Principal {
	id := st.Identities[name]
	p := facts.Principal{Name: name, Groups: id.Groups, Attributes: id.Attributes}
	if id.Key != "" {
		p.Key, _ = config.KeyFingerprint(id.Key)
	}
	return p
}

func (s held) explainIdentity(r *http.Request, _ struct{}) (any, error) {
	query := r.URL.Query()
	name := query.Get("identity")
	if name == "" {
		return nil, fmt.Errorf("explain needs an identity")
	}
	return s.explainDeclared(r.Context(), s.settings.Load(), name, query.Get("connection"), query.Get("action"), nil)
}

func (s held) explainDeclared(ctx context.Context, st *settings, name, connection, action string, parameters map[string]any) (explanation, error) {
	if _, declared := st.Identities[name]; !declared {
		return explanation{}, httpError{fmt.Errorf("no identity %s", name), http.StatusNotFound}
	}
	return s.explain(ctx, st, st.declaredPrincipal(name), connection, action, parameters)
}

type sample struct {
	Identity   string         `json:"identity"`
	Connection string         `json:"connection"`
	Action     string         `json:"action"`
	Parameters map[string]any `json:"parameters,omitempty"`
}

type sampleResult struct {
	sample
	Active   any `json:"active"`
	Proposed any `json:"proposed"`
}

// A sample that one policy cannot explain, such as for a connection it removes, says why instead.
func (s held) explainSample(ctx context.Context, st *settings, in sample) any {
	e, err := s.explainDeclared(ctx, st, in.Identity, in.Connection, in.Action, in.Parameters)
	if err != nil {
		return map[string]string{"error": err.Error()}
	}
	return e
}

// An identity explains only connections it reaches, as its policy view lists only those.
func (s held) explainSelf(r *http.Request, _ struct{}, p facts.Principal) (any, error) {
	query := r.URL.Query()
	connection := query.Get("connection")
	if !s.settings.Load().Reaches(p.Name, p.Groups, connection) {
		return nil, httpError{fmt.Errorf("no connection %s", connection), http.StatusNotFound}
	}
	return s.explain(r.Context(), s.settings.Load(), p, connection, query.Get("action"), nil)
}
