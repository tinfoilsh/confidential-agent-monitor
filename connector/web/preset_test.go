package web_test

import (
	"fmt"
	"io/fs"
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
		want                []facts.Resource
	}{
		{"github", "PUT", "https://api.github.com/repos/acme/api/collaborators/Bob", nil, []facts.Resource{{Kind: "repository", Name: "acme/api"}, {Kind: "user", Name: "bob"}}},
		{"github", "POST", "https://api.github.com/repos/acme/api/forks", nil, []facts.Resource{{Kind: "organization"}, {Kind: "repository", Name: "acme/api"}}},
		{"github", "POST", "https://api.github.com/repos/acme/api/forks", map[string]any{"organization": "other"}, []facts.Resource{{Kind: "organization", Name: "other"}, {Kind: "repository", Name: "acme/api"}}},
		{"github", "POST", "https://api.github.com/repos/acme/api/transfer", map[string]any{"new_owner": "other"}, []facts.Resource{{Kind: "organization", Name: "other"}, {Kind: "repository", Name: "acme/api"}}},
		{"github", "POST", "https://api.github.com/orgs/acme/repos", map[string]any{"name": "new"}, []facts.Resource{{Kind: "repository", Name: "acme/new"}}},
		{"github", "GET", "https://api.github.com/repos/acme/api/branches/main", nil, []facts.Resource{{Kind: "branch", Name: "acme/api/main"}}},
		{"github", "POST", "https://github.com/acme/api/git-receive-pack", pkt("shallow "+strings.Repeat("2", 40)+"\n") + pkt(update+"heads/agent/x\x00report-status") + pkt(update+"tags/v1\n") + "0000PACK", []facts.Resource{{Kind: "branch", Name: "acme/api/agent/x"}}},
		{"github", "POST", "https://github.com/acme/api/git-receive-pack", pkt(update + "heads/agent/x"), []facts.Resource{{Kind: "branch"}, {Kind: "repository", Name: "acme/api"}}},
		{"slack", "POST", "https://slack.com/api/conversations.invite", map[string]any{"channel": "C1", "users": "U1, U2"}, []facts.Resource{{Kind: "channel", Name: "C1"}, {Kind: "user", Name: "u1"}, {Kind: "user", Name: "u2"}}},
		{"google_drive", "PATCH", "https://www.googleapis.com/drive/v3/files/F1?addParents=P1&removeParents=P0", nil, []facts.Resource{{Kind: "file", Name: "F1"}, {Kind: "file", Name: "P1"}}},
		{"google_drive", "PATCH", "https://www.googleapis.com/drive/v3/files/F1", map[string]any{"name": "renamed"}, []facts.Resource{{Kind: "file", Name: "F1"}}},
		{"google_drive", "POST", "https://www.googleapis.com/drive/v3/files/F1/permissions", map[string]any{"type": "user", "role": "reader", "emailAddress": "bob@example.com"}, []facts.Resource{{Kind: "file", Name: "F1"}, {Kind: "user", Name: "bob@example.com"}}},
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
		if err != nil || o.Operation == nil || !slices.Equal(o.Resources, c.want) {
			t.Errorf("%s %s acts on %v (%v), want %v", c.method, c.url, o.Resources, err, c.want)
		}
	}
}
