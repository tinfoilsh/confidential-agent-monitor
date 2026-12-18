package web_test

import (
	"fmt"
	"io/fs"
	"maps"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/tinfoilsh/confidential-agent-monitor/connector/catalog"
	"github.com/tinfoilsh/confidential-agent-monitor/connector/web"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
)

// A request to a shipped preset acts on whom it hands a resource to and where it puts it, as well as on the resource.
func TestRequestsNameRecipientsAndDestinations(t *testing.T) {
	pkt := func(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }
	update := strings.Repeat("0", 40) + " " + strings.Repeat("1", 40) + " refs/"
	for _, c := range []struct {
		preset, method, url string
		body                any
		want                facts.Resources
	}{
		{"github", "PUT", "https://api.github.com/repos/acme/api/collaborators/Bob", nil, facts.Resources{"repository": {"acme/api"}, "user": {"bob"}}},
		{"github", "POST", "https://api.github.com/repos/acme/api/forks", nil, facts.Resources{"organization": {""}, "repository": {"acme/api"}}},
		{"github", "POST", "https://api.github.com/repos/acme/api/forks", map[string]any{"organization": "other"}, facts.Resources{"organization": {"other"}, "repository": {"acme/api"}}},
		{"github", "POST", "https://api.github.com/repos/acme/api/transfer", map[string]any{"new_owner": "other"}, facts.Resources{"organization": {"other"}, "repository": {"acme/api"}}},
		{"github", "POST", "https://api.github.com/orgs/acme/repos", map[string]any{"name": "new"}, facts.Resources{"repository": {"acme/new"}}},
		{"github", "GET", "https://api.github.com/repos/acme/api/branches/main", nil, facts.Resources{"branch": {"acme/api/main"}}},
		{"github", "POST", "https://github.com/acme/api/git-receive-pack", pkt("shallow "+strings.Repeat("2", 40)+"\n") + pkt(update+"heads/agent/x\x00report-status") + pkt(update+"tags/v1\n") + "0000PACK", facts.Resources{"branch": {"acme/api/agent/x"}}},
		{"github", "POST", "https://github.com/acme/api/git-receive-pack", pkt(update + "heads/agent/x"), facts.Resources{"branch": {""}, "repository": {"acme/api"}}},
		{"slack", "POST", "https://slack.com/api/conversations.invite", map[string]any{"channel": "C1", "users": "U1, U2"}, facts.Resources{"channel": {"C1"}, "user": {"u1", "u2"}}},
		{"google_drive", "PATCH", "https://www.googleapis.com/drive/v3/files/F1?addParents=P1&removeParents=P0", nil, facts.Resources{"file": {"F1", "P1"}}},
		{"google_drive", "PATCH", "https://www.googleapis.com/drive/v3/files/F1", map[string]any{"name": "renamed"}, facts.Resources{"file": {"F1"}}},
		{"google_drive", "POST", "https://www.googleapis.com/drive/v3/files/F1/permissions", map[string]any{"type": "user", "role": "reader", "emailAddress": "bob@example.com"}, facts.Resources{"file": {"F1"}, "user": {"bob@example.com"}}},
	} {
		definition, err := fs.ReadFile(catalog.Shipped, c.preset+".json")
		if err != nil {
			t.Fatal(err)
		}
		setup, err := web.New(definition, nil, nil, noSlots{})
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(c.url)
		if err != nil {
			t.Fatal(err)
		}
		h := &web.HTTPFacts{Method: c.method, Origin: u.Scheme + "://" + u.Host, Host: u.Host, Path: u.Path, Query: u.Query(), BodyKind: "none"}
		switch body := c.body.(type) {
		case map[string]any:
			h.BodyKind, h.Body = web.BodyJSON, body
		case string:
			r := httptest.NewRequest(c.method, c.url, strings.NewReader(body))
			r.Header.Set("Content-Type", "application/x-git-receive-pack-request")
			if err := web.Inspect(r, h, bodyLimit, bodyLimit, nil, nil); err != nil {
				t.Fatal(err)
			}
		}
		o, err := (&web.Request{HTTP: h}).Describe(setup)
		if err != nil || o.Operation == nil || !maps.EqualFunc(o.Resources, c.want, slices.Equal) {
			t.Errorf("%s %s acts on %v (%v), want %v", c.method, c.url, o.Resources, err, c.want)
		}
	}
}
