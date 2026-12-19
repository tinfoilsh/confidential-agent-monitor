package tunnel

import (
	"bytes"
	"context"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tinfoilsh/confidential-agent-monitor/client/agent"
)

func TestCredentialEnvironment(t *testing.T) {
	connection := func(name string, placeholders map[string]string) agent.Connection {
		return agent.Connection{Name: name, Placeholders: placeholders}
	}
	tests := []struct {
		name        string
		connections []agent.Connection
		want        []setting
	}{
		{name: "a variable of one connection", connections: []agent.Connection{
			connection("openai", map[string]string{"OPENAI_API_KEY": "tfm_b", "token": "tfm_c"}),
			connection("github", map[string]string{"GITHUB_TOKEN": "tfm_a", "token": "tfm_a"}),
		}, want: []setting{
			{"MONITOR_CREDENTIAL_GITHUB_GITHUB_TOKEN", "tfm_a"}, {"MONITOR_CREDENTIAL_GITHUB_TOKEN", "tfm_a"},
			{"MONITOR_CREDENTIAL_OPENAI_OPENAI_API_KEY", "tfm_b"}, {"MONITOR_CREDENTIAL_OPENAI_TOKEN", "tfm_c"},
			{"GITHUB_TOKEN", "tfm_a"}, {"OPENAI_API_KEY", "tfm_b"},
		}},
		{name: "a variable of two connections", connections: []agent.Connection{
			connection("b", map[string]string{"API_KEY": "tfm_2"}), connection("a", map[string]string{"API_KEY": "tfm_1"}),
		}, want: []setting{{"MONITOR_CREDENTIAL_A_API_KEY", "tfm_1"}, {"MONITOR_CREDENTIAL_B_API_KEY", "tfm_2"}}},
		{name: "names that a placeholder must not take", connections: []agent.Connection{connection("x", map[string]string{
			"PATH": "tfm_1", "MONITOR_X": "tfm_2", "GIT_CONFIG_COUNT": "tfm_3", "LD_PRELOAD": "tfm_4", "DYLD_X": "tfm_5",
			"bad-name": "tfm_6", "1X": "tfm_7", "http_proxy": "tfm_8", "OK_1": "tfm_9",
		})}, want: []setting{
			{"MONITOR_CREDENTIAL_X_1X", "tfm_7"}, {"MONITOR_CREDENTIAL_X_DYLD_X", "tfm_5"}, {"MONITOR_CREDENTIAL_X_GIT_CONFIG_COUNT", "tfm_3"},
			{"MONITOR_CREDENTIAL_X_LD_PRELOAD", "tfm_4"}, {"MONITOR_CREDENTIAL_X_MONITOR_X", "tfm_2"}, {"MONITOR_CREDENTIAL_X_OK_1", "tfm_9"},
			{"MONITOR_CREDENTIAL_X_PATH", "tfm_1"}, {"MONITOR_CREDENTIAL_X_BAD_NAME", "tfm_6"}, {"MONITOR_CREDENTIAL_X_HTTP_PROXY", "tfm_8"},
			{"OK_1", "tfm_9"},
		}},
		{name: "credentials that come to one name", connections: []agent.Connection{
			connection("a-b", map[string]string{"c": "tfm_1"}), connection("a", map[string]string{"b_c": "tfm_2", "B-C": "tfm_3"}),
		}, want: []setting{
			{"MONITOR_CREDENTIAL_A_B_C_5C89F2D31125", "tfm_3"}, {"MONITOR_CREDENTIAL_A_B_C_C7BC6FB68CE7", "tfm_2"},
			{"MONITOR_CREDENTIAL_A_B_C_97A167673BEA", "tfm_1"}, {"b_c", "tfm_2"}, {"c", "tfm_1"},
		}},
		{name: "names outside ASCII", connections: []agent.Connection{
			connection("café", map[string]string{"k": "tfm_1"}), connection("caf_", map[string]string{"k": "tfm_2"}),
		}, want: []setting{{"MONITOR_CREDENTIAL_CAF__K_4863ECF55FDF", "tfm_2"}, {"MONITOR_CREDENTIAL_CAF__K_D7B09B2EF4A3", "tfm_1"}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := credentialEnvironment(test.connections)
			if err != nil || !slices.Equal(got, test.want) {
				t.Errorf("credentialEnvironment = %v, %v, want %v", got, err, test.want)
			}
		})
	}
	for _, value := range []string{"secret", "", "tfm_", "tfm_a b", "tfm_a\n"} {
		_, err := credentialEnvironment([]agent.Connection{connection("x", map[string]string{"K": value})})
		if err == nil || err.Error() != "invalid placeholder for x.K" {
			t.Errorf("credentialEnvironment with the placeholder %q = %v", value, err)
		}
	}
}

func TestASCIIJSON(t *testing.T) {
	for text, want := range map[string]string{
		"plain": `"plain"`, "a\"b\\c": `"a\"b\\c"`, "\n\r\t\b\f\x00\x7f": `"\n\r\t\b\f\u0000\u007f"`, "é€": `"\u00e9\u20ac"`, "\U00010348\u2028": `"\ud800\udf48\u2028"`, "<&>": `"<&>"`,
	} {
		if got := asciiJSON(text); got != want {
			t.Errorf("asciiJSON(%q) = %s, want %s", text, got, want)
		}
	}
}

const (
	githubConnection = `{"kind": "http", "name": "github", "state": "ready", "host": "github.perimeter", "hosts": ["github.com", "*.github.com"],
		"placeholders": {"token": "tfm_gh", "GITHUB_TOKEN": "tfm_gh"},
		"slots": [{"origin": "https://github.com", "value": "token", "basic": "password"},
			{"origin": "https://github.com", "path": "/org", "value": "token", "basic": "password"},
			{"origin": "https://api.github.com", "value": "token", "header": "Authorization"}]}`
	openaiConnection = `{"kind": "http", "name": "openai", "state": "pending", "host": "openai.perimeter", "hosts": ["api.openai.com"],
		"placeholders": {"token": "tfm_oa", "OPENAI_API_KEY": "tfm_oa"}, "slots": [{"origin": "https://api.openai.com", "value": "token"}]}`
	postgresConnection = `{"kind": "postgres", "name": "db", "state": "ready", "host": "db.perimeter", "hosts": null, "placeholders": null, "slots": null}`
)

func TestEnvironment(t *testing.T) {
	ca := testCA(t)
	session := testSession(t, listingOf(t, ca, githubConnection, openaiConnection, postgresConnection), echo)
	roots := filepath.Join(t.TempDir(), "roots.pem")
	write(t, roots, "system roots")
	session.client.SSHConfig = "/etc/perimeter/ssh_config"
	session.client.Env = []string{
		"PATH=/usr/bin:/bin", "EMPTY=", "WITH=an=equals sign", "SSL_CERT_FILE=" + roots,
		"MONITOR_CREDENTIAL_OLD=tfm_old", "GITHUB_TOKEN=a real token", "OPENAI_API_KEY=a real key", "token=another",
		"NO_PROXY=example.com", "https_proxy=http://proxy.example", "NODE_TLS_REJECT_UNAUTHORIZED=0",
		"GIT_SSL_NO_VERIFY=1", "GIT_CONFIG_PARAMETERS='a.b=c'", "PYTHONHTTPSVERIFY=0", "REQUEST_METHOD=GET",
		"MONITOR_SSH_CONFIG=/elsewhere", "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=user.name", "GIT_CONFIG_VALUE_0=Somebody",
	}
	var log bytes.Buffer
	env, err := session.environment(context.Background(), nil, "", "/opt/perimeter/it's here", &log)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := log.String(), "perimeter: connection 'openai' is not ready; other connections remain available\n"; got != want {
		t.Errorf("log = %q, want %q", got, want)
	}
	directory := session.Directory()
	bundle := filepath.Join(directory, "ca.pem")
	proxy := env["HTTP_PROXY"]
	if !strings.HasPrefix(proxy, "http://127.0.0.1:") {
		t.Fatalf("HTTP_PROXY = %q", proxy)
	}
	want := map[string]string{
		"PATH": "/usr/bin:/bin", "EMPTY": "", "WITH": "an=equals sign",
		"MONITOR_CREDENTIAL_GITHUB_GITHUB_TOKEN": "tfm_gh", "MONITOR_CREDENTIAL_GITHUB_TOKEN": "tfm_gh",
		"MONITOR_CREDENTIAL_OPENAI_OPENAI_API_KEY": "tfm_oa", "MONITOR_CREDENTIAL_OPENAI_TOKEN": "tfm_oa",
		"GITHUB_TOKEN": "tfm_gh", "OPENAI_API_KEY": "tfm_oa",
		"HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "ALL_PROXY": proxy, "http_proxy": proxy, "https_proxy": proxy, "all_proxy": proxy,
		"NO_PROXY": "", "no_proxy": "",
		"SSL_CERT_FILE": bundle, "CURL_CA_BUNDLE": bundle, "REQUESTS_CA_BUNDLE": bundle, "NODE_EXTRA_CA_CERTS": bundle, "GIT_SSL_CAINFO": bundle, "NIX_SSL_CERT_FILE": bundle,
		"NODE_USE_ENV_PROXY": "1", "NODE_TLS_REJECT_UNAUTHORIZED": "1",
		"MONITOR_SESSION": directory, "MONITOR_CLIENT_PROFILE": "perimeter", "MONITOR_SSH_HOST": "perimeter", "MONITOR_SSH_CONFIG": "/etc/perimeter/ssh_config",
		"GIT_CONFIG_KEY_0": "user.name", "GIT_CONFIG_VALUE_0": "Somebody",
		"GIT_CONFIG_KEY_1": "http.proxy", "GIT_CONFIG_VALUE_1": proxy,
		"GIT_CONFIG_KEY_2": "http.sslCAInfo", "GIT_CONFIG_VALUE_2": bundle,
		"GIT_CONFIG_KEY_3": "http.sslVerify", "GIT_CONFIG_VALUE_3": "true",
		"GIT_CONFIG_KEY_4": "credential.helper", "GIT_CONFIG_VALUE_4": "",
		"GIT_CONFIG_KEY_5": "credential.helper", "GIT_CONFIG_VALUE_5": `!'/opt/perimeter/it'"'"'s here' _git-credential file ` + directory + "/git-credential.json",
		"GIT_CONFIG_KEY_6": "credential.useHttpPath", "GIT_CONFIG_VALUE_6": "true",
		"GIT_CONFIG_KEY_7": "http.https://github.com.proxy", "GIT_CONFIG_VALUE_7": proxy,
		"GIT_CONFIG_KEY_8": "http.https://github.com.sslCAInfo", "GIT_CONFIG_VALUE_8": bundle,
		"GIT_CONFIG_KEY_9": "http.https://github.com.sslVerify", "GIT_CONFIG_VALUE_9": "true",
		"GIT_CONFIG_KEY_10": "http.https://github.com.extraHeader", "GIT_CONFIG_VALUE_10": "",
		"GIT_CONFIG_KEY_11": "url.https://github.com/.insteadOf", "GIT_CONFIG_VALUE_11": "git@github.com:",
		"GIT_CONFIG_KEY_12": "url.https://github.com/.insteadOf", "GIT_CONFIG_VALUE_12": "ssh://git@github.com/",
		"GIT_CONFIG_COUNT": "13", "GIT_TERMINAL_PROMPT": "0",
	}
	for _, name := range slices.Sorted(maps.Keys(want)) {
		if got, found := env[name]; !found || got != want[name] {
			t.Errorf("%s = %q, %v, want %q", name, got, found, want[name])
		}
	}
	for name := range env {
		if _, found := want[name]; !found {
			t.Errorf("%s = %q is not expected", name, env[name])
		}
	}
	if got := read(t, bundle); got != "system roots\n"+ca {
		t.Errorf("CA bundle = %q", got)
	}
	if got, want := read(t, filepath.Join(directory, "git-credential.json")),
		`[{"origin":"https://github.com","path":"","password":"tfm_gh"},{"origin":"https://github.com","path":"/org","password":"tfm_gh"}]`; got != want {
		t.Errorf("slots for Git = %s, want %s", got, want)
	}
	if got := session.Connections(); len(got) != 2 || got[0].Name != "github" || got[1].Name != "openai" || session.routes != nil {
		t.Errorf("connections = %v with routes %v", got, session.routes)
	}

	// The proxy that the environment names reaches the Perimeter.
	if got := viaAddress(t, strings.TrimPrefix(proxy, "http://"), "CONNECT example.com:443 HTTP/1.1\r\n\r\nping"); got != "HTTP/1.1 200 Connection established\r\n\r\nping" {
		t.Errorf("proxy answered %q", got)
	}
}

func TestEnvironmentSelection(t *testing.T) {
	ca := testCA(t)
	listing := listingOf(t, ca, githubConnection, openaiConnection, postgresConnection)
	tests := []struct {
		name     string
		selected []string
		profile  string
		wantErr  string
	}{
		{name: "a ready connection", selected: []string{"github"}, profile: "work"},
		{name: "unknown ones", selected: []string{"zeta", "github", "db", "zeta"}, wantErr: "HTTP connections are not accessible: db, zeta"},
		{name: "one that is not ready", selected: []string{"github", "openai"}, wantErr: "connection 'openai' is not ready; check perimeter connections"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			session := testSession(t, listing, echo)
			var log bytes.Buffer
			env, err := session.environment(context.Background(), test.selected, test.profile, "/usr/bin/perimeter", &log)
			if test.wantErr != "" {
				if err == nil || err.Error() != test.wantErr {
					t.Fatalf("environment = %v, want error %q", err, test.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if env["MONITOR_CLIENT_PROFILE"] != test.profile || env["MONITOR_SSH_CONFIG"] != "" || env["OPENAI_API_KEY"] != "" || env["GITHUB_TOKEN"] != "tfm_gh" || log.Len() != 0 {
				t.Errorf("environment = %v with log %q", env, log.String())
			}
			if len(session.routes) != 1 || session.routes[0].Name != "github" || len(session.Connections()) != 1 {
				t.Errorf("routes = %v", session.routes)
			}
			if got := read(t, filepath.Join(session.Directory(), "ca.pem")); !strings.HasSuffix(got, ca) {
				t.Errorf("CA bundle ends with %q", got[max(0, len(got)-80):])
			}
		})
	}

	session := testSession(t, listingOf(t, "not a certificate", githubConnection), echo)
	if _, err := session.Environment(context.Background(), nil, "", "/usr/bin/perimeter"); err == nil || err.Error() != "invalid CA certificate from the Perimeter" {
		t.Errorf("Environment with an unreadable CA = %v", err)
	}
	session = testSession(t, listingOf(t, ca, githubConnection), echo)
	session.client.Env = []string{"GIT_CONFIG_COUNT="}
	if _, err := session.Environment(context.Background(), nil, "", "/usr/bin/perimeter"); err == nil || err.Error() != "invalid inherited GIT_CONFIG_COUNT" {
		t.Errorf("Environment with an empty GIT_CONFIG_COUNT = %v", err)
	}
}

func TestExports(t *testing.T) {
	api := agent.API{Caller: fakeAPI(listingOf(t, "any", githubConnection, postgresConnection))}
	got, err := Exports(context.Background(), api, "/usr/local/bin/perimeter", "")
	if err != nil {
		t.Fatal(err)
	}
	want := `export GIT_CONFIG_COUNT=5
export MONITOR_CREDENTIAL_GITHUB_GITHUB_TOKEN=tfm_gh
export MONITOR_CREDENTIAL_GITHUB_TOKEN=tfm_gh
export GITHUB_TOKEN=tfm_gh
export token=tfm_gh
export GIT_CONFIG_KEY_0=credential.helper
export GIT_CONFIG_VALUE_0=''
export GIT_CONFIG_KEY_1=credential.helper
export GIT_CONFIG_VALUE_1='!/usr/local/bin/perimeter _git-credential slots '"'"'[{"origin":"https://github.com","path":"","password":"tfm_gh"},{"origin":"https://github.com","path":"/org","password":"tfm_gh"}]'"'"''
export GIT_CONFIG_KEY_2=credential.useHttpPath
export GIT_CONFIG_VALUE_2=true
export GIT_CONFIG_KEY_3=url.https://github.com/.insteadOf
export GIT_CONFIG_VALUE_3=git@github.com:
export GIT_CONFIG_KEY_4=url.https://github.com/.insteadOf
export GIT_CONFIG_VALUE_4=ssh://git@github.com/
export GIT_TERMINAL_PROMPT=0`
	if got != want {
		t.Errorf("Exports =\n%s\nwant\n%s", got, want)
	}

	got, err = Exports(context.Background(), agent.API{Caller: fakeAPI(listingOf(t, "any", postgresConnection))}, "/usr/local/bin/perimeter", "7")
	want = `export GIT_CONFIG_COUNT=10
export GIT_CONFIG_KEY_7=credential.helper
export GIT_CONFIG_VALUE_7=''
export GIT_CONFIG_KEY_8=credential.helper
export GIT_CONFIG_VALUE_8='!/usr/local/bin/perimeter _git-credential slots '"'"'[]'"'"''
export GIT_CONFIG_KEY_9=credential.useHttpPath
export GIT_CONFIG_VALUE_9=true
export GIT_TERMINAL_PROMPT=0`
	if err != nil || got != want {
		t.Errorf("Exports after inherited settings =\n%s\n%v, want\n%s", got, err, want)
	}
	if _, err := Exports(context.Background(), api, "/usr/local/bin/perimeter", "many"); err == nil || err.Error() != "invalid inherited GIT_CONFIG_COUNT" {
		t.Errorf("Exports with a count that is no number = %v", err)
	}
	if _, err := Exports(context.Background(), agent.API{Caller: fakeAPI(`{"connections": {}, "ca": "any"}`)}, "/usr/local/bin/perimeter", ""); err == nil || err.Error() != "invalid connection list from the Perimeter" {
		t.Errorf("Exports with an unreadable list = %v", err)
	}
}
