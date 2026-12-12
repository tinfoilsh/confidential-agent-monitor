package credential

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRescopeAsksForThePresetScopesAtRenewal(t *testing.T) {
	asked := make(chan string, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		asked <- r.Form.Get("scope")
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"device_code": "device", "user_code": "ABCD-1234", "verification_uri": server(r) + "/device",
			"expires_in": 60, "interval": 5,
		})
	}))
	defer server.Close()
	stored := encodeOAuth(encodeGrant(Grant{
		ClientID: "client", DeviceAuthURL: server.URL + "/device/code", TokenURL: server.URL + "/token",
		AccessToken: "old-token", Scope: "repo read:org gist", RequiredScopes: []string{"repo", "read:org", "gist"},
	}))
	start := func(credential json.RawMessage) string {
		t.Helper()
		signIns := NewSignIns(SignInLimits{Timeout: 10 * time.Second, Lifetime: time.Minute, MaxResponseBytes: 1 << 20,
			MaxDeviceExpiry: time.Hour, MaxDeviceInterval: 60}, "test")
		sign, err := signIns.Start(context.Background(), server.Client(), credential, "", "session",
			func(context.Context, json.RawMessage) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		signIns.Finish(context.Background(), sign.State, "session", SignInResult{})
		return <-asked
	}
	if got := start(stored); got != "repo read:org gist" {
		t.Fatalf("stored grant asked for %q", got)
	}
	renewed := Rescope(stored, "repo workflow admin:org gist", []string{"repo", "admin:org", "gist"})
	if got := start(renewed); got != "repo workflow admin:org gist" {
		t.Fatalf("renewal asked for %q", got)
	}
	c, err := decode(renewed)
	if err != nil {
		t.Fatal(err)
	}
	g, err := DecodeGrant(c.oauth)
	if err != nil {
		t.Fatal(err)
	}
	if g.ClientID != "client" || g.AccessToken != "old-token" || len(g.RequiredScopes) != 3 || g.RequiredScopes[1] != "admin:org" {
		t.Fatalf("renewal changed more than the scopes: %+v", g)
	}
	// Nothing to ask for, and credentials that are not grants, stay as they are.
	if got := Rescope(stored, "", nil); string(got) != string(stored) {
		t.Fatalf("changed %s", got)
	}
	if got := Rescope(json.RawMessage(`"token"`), "repo", nil); string(got) != `"token"` {
		t.Fatalf("changed %s", got)
	}
}

func server(r *http.Request) string { return "https://" + r.Host }
