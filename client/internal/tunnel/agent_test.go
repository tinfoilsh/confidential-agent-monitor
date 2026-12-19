package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tinfoilsh/confidential-agent-monitor/client/vm"
)

const (
	anthropicConnection = `{"kind": "http", "name": "claude-api", "state": "ready", "host": "claude-api.perimeter", "hosts": ["api.anthropic.com"],
		"placeholders": {"token": "tfm_token", "ANTHROPIC_API_KEY": "tfm_key"}, "slots": [{"origin": "https://api.anthropic.com", "value": "token"}]}`
	tokenConnection = `{"kind": "http", "name": "by-token", "state": "ready", "placeholders": {"token": "tfm_token", "other": "tfm_other"}, "slots": []}`
	soleConnection  = `{"kind": "http", "name": "sole", "state": "ready", "placeholders": {"api_key": "tfm_sole"}, "slots": []}`
	noneConnection  = `{"kind": "http", "name": "none", "state": "ready", "placeholders": {"a": "tfm_a", "b": "tfm_b"}, "slots": []}`
	downConnection  = `{"kind": "http", "name": "down", "state": "error", "placeholders": {"token": "tfm_down"}, "slots": []}`
)

func TestAgent(t *testing.T) {
	recipe := vm.Agent{
		Name:    "claude",
		Command: []string{"claude", "--dangerously-skip-permissions"},
		Env:     map[string]string{"DISABLE_AUTOUPDATER": "1", "HOME": "/home/agent"},
		Unset:   []string{"ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL"},
		MCP:     []string{"--mcp-config", "{config}", "--note={config}!"},
		Via:     []vm.Via{{Preset: "openai", Key: "OPENAI_API_KEY", Args: []string{"-c", "provider=openai"}}, {Preset: "anthropic", Key: "ANTHROPIC_API_KEY"}},
	}
	environment := []string{"HOME=/root", "ANTHROPIC_AUTH_TOKEN=a real token", "ANTHROPIC_BASE_URL=https://example.com", "ANTHROPIC_API_KEY=a real key", "LANG=C"}
	connections := []string{anthropicConnection, tokenConnection, soleConnection, noneConnection, downConnection, toolsConnection, notesConnection, laterConnection}

	session := mcpSession(t, connections...)
	session.client.Env = environment
	var log bytes.Buffer
	command, env, err := session.Agent(context.Background(), recipe, "anthropic", "claude-api", true, []string{"--", "--resume", "--"}, "/opt/monitor/perimeter", &log)
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(session.Directory(), "mcp.json")
	if want := []string{"claude", "--dangerously-skip-permissions", "--mcp-config", config, "--note=" + config + "!", "--resume", "--"}; !slices.Equal(command, want) {
		t.Errorf("command = %q, want %q", command, want)
	}
	if len(recipe.Command) != 2 {
		t.Errorf("Agent changed its recipe: %q", recipe.Command)
	}
	for name, want := range map[string]string{
		"ANTHROPIC_API_KEY": "tfm_key", "DISABLE_AUTOUPDATER": "1", "HOME": "/home/agent", "LANG": "C",
		"NO_PROXY": "127.0.0.1,localhost,::1", "no_proxy": "127.0.0.1,localhost,::1", "MONITOR_CLIENT_PROFILE": "perimeter",
		"MONITOR_CREDENTIAL_CLAUDE_API_TOKEN": "tfm_token", "MONITOR_CREDENTIAL_SOLE_API_KEY": "tfm_sole",
	} {
		if env[name] != want {
			t.Errorf("%s = %q, want %q", name, env[name], want)
		}
	}
	for _, name := range []string{"ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL"} {
		if value, set := env[name]; set {
			t.Errorf("%s = %q, want it unset", name, value)
		}
	}
	if !strings.HasPrefix(env["HTTPS_PROXY"], "http://127.0.0.1:") || env["SSL_CERT_FILE"] != filepath.Join(session.Directory(), "ca.pem") {
		t.Errorf("HTTPS_PROXY = %q and SSL_CERT_FILE = %q", env["HTTPS_PROXY"], env["SSL_CERT_FILE"])
	}
	var written struct {
		Servers map[string]MCPServer `json:"mcpServers"`
	}
	if err := json.Unmarshal([]byte(read(t, config)), &written); err != nil || len(written.Servers) != 2 ||
		written.Servers["tools"].Type != "http" || !strings.HasPrefix(written.Servers["notes"].URL, "http://127.0.0.1:") {
		t.Errorf("mcp.json = %s, %v", read(t, config), err)
	}
	wantLog := "perimeter: connection 'down' is not ready; other connections remain available\nperimeter: MCP tools ready at "
	if !strings.HasPrefix(log.String(), wantLog) || !strings.Contains(log.String(), "perimeter: MCP connection later is error\n") {
		t.Errorf("log = %q", log.String())
	}

	tests := []struct {
		name       string
		via        string
		connection string
		mcp        bool
		argv       []string
		wantKey    string
		wantLast   string
		wantErr    string
	}{
		{name: "variable of the preset", via: "anthropic", connection: "claude-api", wantKey: "tfm_key", wantLast: "--dangerously-skip-permissions"},
		{name: "token", via: "anthropic", connection: "by-token", argv: []string{"-p", "hello"}, wantKey: "tfm_token", wantLast: "hello"},
		{name: "the only credential", via: "openai", connection: "sole", wantKey: "tfm_sole", wantLast: "provider=openai"},
		{name: "no credential to choose", via: "anthropic", connection: "none", wantErr: "model connection needs a token or ANTHROPIC_API_KEY credential slot"},
		{name: "connection that is not ready", via: "anthropic", connection: "down", wantErr: "the model connection is not ready; check its access and status in the Perimeter"},
		{name: "connection out of reach", via: "anthropic", connection: "tools", wantErr: "the tools connection is not accessible to this bunker; grant it access in the Perimeter"},
		{name: "preset that the agent does not use", via: "gemini", connection: "claude-api", wantErr: "claude does not run on a gemini connection"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			session := mcpSession(t, connections...)
			command, env, err := session.Agent(context.Background(), recipe, test.via, test.connection, test.mcp, test.argv, "/opt/monitor/perimeter", &log)
			if test.wantErr != "" {
				if err == nil || err.Error() != test.wantErr || command != nil || env != nil {
					t.Fatalf("Agent = %q, %v, want error %q", command, err, test.wantErr)
				}
				return
			}
			key := "ANTHROPIC_API_KEY"
			if test.via == "openai" {
				key = "OPENAI_API_KEY"
			}
			if err != nil || env[key] != test.wantKey || command[len(command)-1] != test.wantLast || env["NO_PROXY"] != "" {
				t.Errorf("Agent = %q with %s=%q and NO_PROXY=%q, %v", command, key, env[key], env["NO_PROXY"], err)
			}
		})
	}

	session = mcpSession(t, anthropicConnection, toolsConnection)
	session.api.Caller = fakeAPI(listingOf(t, testCA(t), anthropicConnection, `{"kind": "mcp", "name": "empty", "state": "ready"}`))
	if _, _, err := session.Agent(context.Background(), recipe, "anthropic", "claude-api", true, nil, "/opt/monitor/perimeter", &log); !errors.As(err, new(*url.Error)) {
		t.Errorf("Agent with an MCP connection out of reach = %v", err)
	}
}

func TestAgentWithoutTools(t *testing.T) {
	empty := &fakeMCP{version: "2025-06-18", pages: [][]string{{}}}
	host, port := empty.serve(t)
	session := testSession(t, listingOf(t, testCA(t), anthropicConnection, toolsConnection), func(string) func(net.Conn) {
		return relayTo(net.JoinHostPort(host, strconv.Itoa(port)))
	})
	recipe, _ := vm.FindAgent("claude")
	_, _, err := session.Agent(context.Background(), recipe, "anthropic", "claude-api", true, nil, "/opt/monitor/perimeter", io.Discard)
	if err == nil || err.Error() != "no MCP tools are available; review connection access and tools in the Perimeter" {
		t.Errorf("Agent with MCP connections that show no tools = %v", err)
	}
}
