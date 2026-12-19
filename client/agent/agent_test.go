package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// caller answers each path with a fixed body.
type caller map[string]string

func (c caller) Call(_ context.Context, method, path string, body []byte) ([]byte, error) {
	answer, known := c[method+" "+path]
	if !known {
		return nil, errors.New("HTTP 404: no such route")
	}
	return []byte(answer), nil
}

func TestConnections(t *testing.T) {
	ctx := context.Background()
	listing, err := API{caller{"GET /connections": `{"ca": "PEM", "connections": [
		{"kind": "http", "name": "github", "state": "ready", "host": "github.perimeter", "hosts": ["*.github.com"], "level": "ask",
		 "placeholders": {"GH_TOKEN": "tfm_abc"}, "slots": [{"origin": "https://github.com", "value": "GH_TOKEN", "basic": "password"}]},
		{"kind": "ssh", "name": "box", "state": "unset", "host": "box.perimeter", "hosts": null, "placeholders": null, "slots": null}]}`}}.Connections(ctx)
	if err != nil {
		t.Fatal(err)
	}
	github, box := listing.Connections[0], listing.Connections[1]
	if github.Placeholders["GH_TOKEN"] != "tfm_abc" || github.Slots[0].Basic != "password" || github.Hosts[0] != "*.github.com" || !strings.Contains(string(github.Raw), `"level": "ask"`) {
		t.Errorf("github = %+v", github)
	}
	// Only an HTTP connection has placeholders, even when it has none to show.
	if box.Placeholders != nil || box.State == StateReady {
		t.Errorf("box = %+v", box)
	}
	for _, invalid := range []string{`{"ca": "", "connections": []}`, `{"ca": "PEM"}`, `{"ca": "PEM", "connections": {}}`, `[]`, `{"ca": "PEM", "connections": [{"placeholders": {"X": 1}}]}`} {
		if _, err := (API{caller{"GET /connections": invalid}}).Connections(ctx); err == nil || err.Error() != "invalid connection list from the Perimeter" {
			t.Errorf("Connections(%s) = %v", invalid, err)
		}
	}
}

func TestCatalog(t *testing.T) {
	ctx := context.Background()
	catalog, err := API{caller{"GET /catalog": `{"catalog_id": "c1", "vocabulary": {}, "presets": {"github": {"title": "GitHub"}, "postgres": {"title": "PostgreSQL", "group": "protocol"}}}`}}.Catalog(ctx)
	if err != nil || catalog.Presets["postgres"].Group != "protocol" || catalog.Presets["github"].Title != "GitHub" || len(catalog.Raw) == 0 {
		t.Fatalf("catalog = %+v, %v", catalog, err)
	}
	for _, invalid := range []string{`{}`, `{"catalog_id": "c1", "presets": {}}`, `{"catalog_id": "c1", "vocabulary": {}, "presets": {"x": {}}}`, `{"catalog_id": "c1", "vocabulary": {}, "presets": {"x": {"title": "X", "group": 3}}}`} {
		if _, err := (API{caller{"GET /catalog": invalid}}).Catalog(ctx); err == nil || err.Error() != "invalid preset catalog from the Perimeter" {
			t.Errorf("Catalog(%s) = %v", invalid, err)
		}
	}
}

func TestPolicyAndExplain(t *testing.T) {
	ctx := context.Background()
	api := API{caller{
		"GET /policy":               `{"source": "own\n"}`,
		"GET /admin/policy/global":  `{"source": "global\n"}`,
		"GET /explain?connection=a": `{"resolved": {"level": "ask", "effects": {"write": {"mode": "ask", "from": "identities.me"}}, "actions": {}}}`,
		"GET /explain?action=repos.push&connection=git+hub": `{"resolved": {"level": "ask", "effects": {}}, "modes": {"write": {"mode": "allow", "from": "rule"}},
			"decision": {"outcome": "approval", "reasons": ["writes"], "gaps": [{"id": "write", "message": "needs approval"}]}}`,
	}}
	if own, err := api.Policy(ctx, false); err != nil || own.Source != "own\n" {
		t.Errorf("policy = %+v, %v", own, err)
	}
	if global, err := api.Policy(ctx, true); err != nil || global.Source != "global\n" {
		t.Errorf("global policy = %+v, %v", global, err)
	}
	if plain, err := api.Explain(ctx, "a", ""); err != nil || plain.Resolved.Effects["write"].From != "identities.me" {
		t.Errorf("explain = %+v, %v", plain, err)
	}
	if decided, err := api.Explain(ctx, "git hub", "repos.push"); err != nil || decided.Decision.Gaps[0].ID != "write" || decided.Modes["write"].Mode != "allow" {
		t.Errorf("explain with an action = %+v, %v", decided, err)
	}
}

func TestProposal(t *testing.T) {
	ctx := context.Background()
	id := "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	api := API{caller{
		"GET /policy/proposals/" + id:         `{"id": "` + id + `", "state": "pending"}`,
		"GET /policy/proposals/" + id + "234": `{"id": "` + id + `", "state": "pending"}`,
		"GET /policy/proposals/" + id + "567": `{"id": "` + id + `567", "state": "approved"}`,
	}}
	if status, err := api.Proposal(ctx, id); err != nil || !strings.Contains(string(status), "pending") {
		t.Errorf("status = %s, %v", status, err)
	}
	for _, bad := range []string{"short", id + "/../x", strings.ToLower(id)} {
		if _, err := api.Proposal(ctx, bad); err == nil || !strings.Contains(err.Error(), "26 base32 characters") {
			t.Errorf("Proposal(%q) = %v", bad, err)
		}
	}
	// The answer must be about this proposal and in a state the client knows.
	for _, wrong := range []string{id + "234", id + "567"} {
		if _, err := api.Proposal(ctx, wrong); err == nil || err.Error() != "invalid proposal status from the Perimeter" {
			t.Errorf("Proposal(%q) = %v", wrong, err)
		}
	}
}
