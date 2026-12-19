package profile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/state"
	"github.com/tinfoilsh/confidential-agent-monitor/client/owner"
	"github.com/tinfoilsh/confidential-agent-monitor/client/vm"
)

const hostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPLqxS1XBkkBvJMfdcZ9Qr46OuFJ6sG6ZJqK0yX9D0sX"

// perimeter is an owner API that keeps identities and records what authenticated each call.
type perimeter struct {
	mu         sync.Mutex
	identities map[string]map[string]any
	generation uint64
	unlocks    []uint64
	auth       []string
}

func (p *perimeter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.auth = append(p.auth, r.Header.Get("Authorization")+r.Header.Get("X-Tinfoil-Session"))
	path := strings.TrimPrefix(r.URL.Path, "/api")
	switch r.Method + " " + path {
	case "POST /unlock":
		var input struct{ Generation uint64 }
		json.NewDecoder(r.Body).Decode(&input)
		p.unlocks = append(p.unlocks, input.Generation)
	case "POST /policy/edits":
		var input struct{ Changes []owner.Change }
		json.NewDecoder(r.Body).Decode(&input)
		for _, change := range input.Changes {
			if change.Delete {
				delete(p.identities, change.Path[1])
			} else {
				p.identities[change.Path[1]] = change.Value.(map[string]any)
			}
		}
	case "GET /":
	default:
		http.NotFound(w, r)
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"generation": p.generation, "revision": 1, "host_key": hostKey + "\n",
		"config": map[string]any{"identities": p.identities, "connections": map[string]any{
			"claude-api": map[string]any{"preset": "anthropic", "http": map[string]any{}},
			"gpt":        map[string]any{"preset": "openai", "http": map[string]any{}},
			"gpt-two":    map[string]any{"preset": "openai", "http": map[string]any{}},
			"database":   map[string]any{"preset": "postgres", "postgres": map[string]any{}},
		}}})
}

func serve(t *testing.T) (*perimeter, string) {
	t.Helper()
	p := &perimeter{identities: map[string]map[string]any{}, generation: 4}
	server := httptest.NewServer(p)
	t.Cleanup(server.Close)
	return p, server.URL
}

func writeOwnerKey(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "owner.key")
	if err := state.Write(path, []byte("correct horse battery staple\n")); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSetupSavesALocalProfile(t *testing.T) {
	p, address := serve(t)
	config := filepath.Join(t.TempDir(), "perimeter", "client.json")
	// A hand-written profile in the same file must survive.
	state.Write(config, []byte(`{"profiles": {"work": {"ssh_host": "work-perimeter", "connections": ["github"]}}}`))
	null, _ := os.Open(os.DevNull)
	defer null.Close()
	options := Options{Config: config, OwnerURL: address, Endpoint: "127.0.0.1:2224", OwnerKeyFile: writeOwnerKey(t),
		Backend: "bwrap", CPUs: 2, Memory: 4096, Disk: 8, Access: []string{"gpt=ask"}}
	var out strings.Builder
	if err := Setup(context.Background(), options, null, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "Saved launch profile 'default'. Owner key stays in ") || !strings.Contains(out.String(), "perimeter launch AGENT, where AGENT is shell or one of claude, ") {
		t.Errorf("said %q", out.String())
	}
	launch, err := LoadLaunch(config, "default")
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(filepath.Dir(config), "launch", "default")
	if launch.Root != Resolve(root) || launch.OwnerURL != address || launch.Access["gpt"].Level != "ask" || len(launch.ID) != 32 || launch.Tinfoil != "" {
		t.Errorf("launch = %+v", launch)
	}
	for name, want := range map[string]string{"host_key": hostKey + "\n", "generation": "4", "owner.key": "correct horse battery staple\n"} {
		if got, err := state.Read(filepath.Join(root, name)); err != nil || string(got) != want {
			t.Errorf("%s = %q, %v", name, got, err)
		}
	}
	// A local Perimeter does not get this computer as an identity: bunkers are enrolled one by one.
	if len(p.identities) != 0 || p.unlocks[0] != 0 || p.auth[0] != "Bearer Y29ycmVjdCBob3JzZSBiYXR0ZXJ5IHN0YXBsZQo=" {
		t.Errorf("perimeter saw identities %v, unlocks %v, auth %v", p.identities, p.unlocks, p.auth)
	}
	if client, err := LoadClient(config, "work"); err != nil || client.SSHHost != "work-perimeter" || client.Connections[0] != "github" {
		t.Errorf("the hand-written profile = %+v, %v", client, err)
	}

	// Set up again, the profile keeps its id and the saved key opens the Perimeter at the saved generation.
	out.Reset()
	options.Access = nil
	if err := Setup(context.Background(), options, null, &out); err != nil || !strings.HasPrefix(out.String(), "Replaced launch profile 'default'.") {
		t.Fatalf("second setup: %v, %q", err, out.String())
	}
	again, _ := LoadLaunch(config, "default")
	if again.ID != launch.ID || len(again.Access) != 0 {
		t.Errorf("second launch = %+v", again)
	}
	opened, err := Open(context.Background(), again, again.Root, "")
	if err != nil {
		t.Fatal(err)
	}
	opened.Close()
	if last := p.unlocks[len(p.unlocks)-1]; last != 4 || opened.Endpoint != "127.0.0.1:2224" {
		t.Errorf("unlocked at generation %d, endpoint %s", last, opened.Endpoint)
	}

	for _, bad := range []Options{
		{Config: config, OwnerURL: address, Endpoint: "127.0.0.1:2224", OwnerKeyFile: options.OwnerKeyFile, CPUs: 64, Memory: 4096, Disk: 8},
		{Config: config, OwnerURL: address, Endpoint: "127.0.0.1", OwnerKeyFile: options.OwnerKeyFile, CPUs: 2, Memory: 4096, Disk: 8},
		{Config: config, OwnerURL: address, Endpoint: "127.0.0.1:2224", OwnerKeyFile: options.OwnerKeyFile, CPUs: 2, Memory: 4096, Disk: 8, Access: []string{"nothing=allow"}},
		{Config: config, OwnerURL: address, Endpoint: "127.0.0.1:2224", OwnerKeyFile: options.OwnerKeyFile, CPUs: 2, Memory: 4096, Disk: 8, Access: []string{"gpt=write"}},
		{Config: config, OwnerURL: address, Endpoint: "127.0.0.1:2224", CPUs: 2, Memory: 4096, Disk: 8},
		{Config: config, Profile: "no/slash", OwnerURL: address, Endpoint: "127.0.0.1:2224", CPUs: 2, Memory: 4096, Disk: 8},
	} {
		if err := Setup(context.Background(), bad, null, io.Discard); err == nil {
			t.Errorf("setup accepted %+v", bad)
		}
	}
	if unchanged, _ := LoadLaunch(config, "default"); unchanged.ID != launch.ID {
		t.Error("a refused setup changed the saved profile")
	}
}

func TestSetupPairsWithAHostedPerimeter(t *testing.T) {
	p, address := serve(t)
	// tinfoil perimeter open prints where its panel is and keeps running.
	bin := t.TempDir()
	script := fmt.Sprintf("#!/bin/sh\n[ \"$*\" = 'perimeter open home --output json' ] || exit 9\necho '{\"panel\": %q, \"session\": \"panel-session\", \"ssh\": \"home.example:2223\"}'\nexec sleep 60\n", address)
	if err := os.WriteFile(filepath.Join(bin, "tinfoil"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	config := filepath.Join(t.TempDir(), "client.json")
	null, _ := os.Open(os.DevNull)
	defer null.Close()
	options := Options{Config: config, Tinfoil: "home", Backend: "docker", CPUs: 2, Memory: 4096, Disk: 8}
	if err := Setup(context.Background(), options, null, io.Discard); err != nil {
		t.Fatal(err)
	}
	launch, err := LoadLaunch(config, "default")
	if err != nil || launch.Tinfoil != "home" || launch.OwnerURL != "" {
		t.Fatalf("launch = %+v, %v", launch, err)
	}
	root := launch.Root
	if _, err := os.Stat(filepath.Join(root, "owner.key")); !os.IsNotExist(err) {
		t.Error("a hosted profile kept an owner key")
	}
	public, err := state.Keypair(filepath.Join(root, "id"))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.identities) != 1 || p.auth[0] != "panel-session" {
		t.Fatalf("identities = %v, auth = %v", p.identities, p.auth)
	}
	for name, identity := range p.identities {
		hostname, _ := os.Hostname()
		if name != owner.IdentityName(hostname, public) || !state.SameKey(identity["key"].(string), public) || len(identity["connections"].(map[string]any)) != 0 {
			t.Errorf("identity %s = %v", name, identity)
		}
	}
	wantConfig := fmt.Sprintf("Host perimeter\n  HostName home.example\n  Port 2223\nHost *.perimeter\n  ProxyJump perimeter\nHost *\n  User monitor\n  IdentityFile %s/id\n  IdentitiesOnly yes\n  UserKnownHostsFile %s/known_hosts\n  GlobalKnownHostsFile /dev/null\n", root, root)
	if got, _ := os.ReadFile(filepath.Join(root, "ssh_config")); string(got) != wantConfig {
		t.Errorf("ssh_config =\n%s", got)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "known_hosts")); string(got) != "perimeter,*.perimeter,[home.example]:2223 "+hostKey+"\n" {
		t.Errorf("known_hosts = %q", got)
	}
	// Paired once: setting the profile up again adds no second identity.
	if err := Setup(context.Background(), options, null, io.Discard); err != nil || len(p.identities) != 1 {
		t.Errorf("second setup: %v, identities %v", err, p.identities)
	}

	t.Setenv("PATH", t.TempDir())
	if _, err := Open(context.Background(), launch, root, ""); err == nil || err.Error() != "a hosted Perimeter needs the tinfoil CLI on PATH" {
		t.Errorf("without tinfoil: %v", err)
	}
}

func TestOpenRefusesAnAnswerWithoutAPanel(t *testing.T) {
	bin := t.TempDir()
	os.WriteFile(filepath.Join(bin, "tinfoil"), []byte("#!/bin/sh\necho 'Looking up Perimeter' >&2\nexit 1\n"), 0o755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if _, err := Open(context.Background(), Launch{Tinfoil: "home"}, t.TempDir(), ""); err == nil || !strings.Contains(err.Error(), "reported no panel") {
		t.Errorf("err = %v", err)
	}
}

func TestEnrollAndRevoke(t *testing.T) {
	p, address := serve(t)
	caller, _ := owner.WithKey(address, "correct horse battery staple")
	api := owner.API{Caller: caller}
	ctx := context.Background()
	directory := t.TempDir()
	path := filepath.Join(directory, "state.json")
	key, err := state.Keypair(filepath.Join(directory, "id"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := state.Keypair(filepath.Join(directory, "other"))
	if err != nil {
		t.Fatal(err)
	}
	bunker := Bunker{Name: "vm-1", Workspace: "/work"}

	if err := Enroll(ctx, api, &bunker, path, key, map[string]Access{"gpt": {"allow"}}); err != nil {
		t.Fatal(err)
	}
	access := p.identities["vm-1"]["connections"].(map[string]any)["gpt"].(map[string]any)
	if !bunker.Enrolled || access["level"] != "allow" {
		t.Fatalf("bunker %+v, identity %v", bunker, p.identities)
	}
	var saved Bunker
	data, _ := state.Read(path)
	if json.Unmarshal(data, &saved) != nil || saved != bunker {
		t.Errorf("saved %s", data)
	}
	// The owner narrows the access; a later launch must not put the initial access back.
	p.identities["vm-1"]["connections"] = map[string]any{}
	if err := Enroll(ctx, api, &bunker, path, strings.Fields(key)[0]+" "+strings.Fields(key)[1]+" another-comment", map[string]Access{"gpt": {"allow"}}); err != nil {
		t.Fatal(err)
	}
	if len(p.identities["vm-1"]["connections"].(map[string]any)) != 0 {
		t.Error("the initial access was replayed")
	}
	if err := Enroll(ctx, api, &bunker, path, other, nil); err == nil || !strings.Contains(err.Error(), "different key") {
		t.Errorf("another key enrolled: %v", err)
	}
	if err := Revoke(ctx, api, "vm-1", other); err == nil || !strings.Contains(err.Error(), "refusing to revoke") {
		t.Errorf("another key revoked: %v", err)
	}
	if err := Revoke(ctx, api, "vm-1", key); err != nil || len(p.identities) != 0 {
		t.Errorf("revoke: %v, %v", err, p.identities)
	}
	if err := Revoke(ctx, api, "vm-1", key); err != nil {
		t.Errorf("revoking twice: %v", err)
	}
	// Revoked by the owner: the bunker must be destroyed, not given a new identity.
	if err := Enroll(ctx, api, &bunker, path, key, nil); err == nil || !strings.Contains(err.Error(), "was revoked") || len(p.identities) != 0 {
		t.Errorf("a revoked bunker enrolled again: %v", err)
	}
}

func TestAgentConnection(t *testing.T) {
	_, address := serve(t)
	caller, _ := owner.WithKey(address, "correct horse battery staple")
	view, err := owner.API{Caller: caller}.View(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	both, _ := vm.FindAgent("opencode")
	if connection, via, err := AgentConnection(view, both, ""); err != nil || connection != "claude-api" || via != "anthropic" {
		t.Errorf("opencode uses %s via %s, %v", connection, via, err)
	}
	if connection, via, err := AgentConnection(view, both, "gpt-two"); err != nil || connection != "gpt-two" || via != "openai" {
		t.Errorf("opencode with a chosen connection uses %s via %s, %v", connection, via, err)
	}
	codex, _ := vm.FindAgent("codex")
	if _, _, err := AgentConnection(view, codex, ""); err == nil || err.Error() != "several openai connections exist; choose one with --connection" {
		t.Errorf("codex: %v", err)
	}
	claude, _ := vm.FindAgent("claude")
	if _, _, err := AgentConnection(view, claude, "gpt"); err == nil || err.Error() != `add anthropic connection in the Perimeter, or choose another than "gpt"` {
		t.Errorf("claude with an openai connection: %v", err)
	}
}

func TestPairWritesAnIPv6EndpointWithoutItsBrackets(t *testing.T) {
	_, address := serve(t)
	ctx := context.Background()
	opened, err := Local(ctx, address, "correct horse battery staple", "[::1]:2223")
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	if err := Pair(ctx, opened, directory); err != nil {
		t.Fatal(err)
	}
	config, _ := os.ReadFile(filepath.Join(directory, "ssh_config"))
	known, _ := os.ReadFile(filepath.Join(directory, "known_hosts"))
	if !strings.HasPrefix(string(config), "Host perimeter\n  HostName ::1\n  Port 2223\n") || string(known) != "perimeter,*.perimeter,[::1]:2223 "+hostKey+"\n" {
		t.Errorf("ssh_config = %q, known_hosts = %q", config, known)
	}
	opened.Endpoint = "::1"
	if err := Pair(ctx, opened, directory); err == nil || err.Error() != "the Perimeter's SSH endpoint has no port" {
		t.Errorf("an endpoint without a port: %v", err)
	}
}

func TestAPromptEndsWithItsContext(t *testing.T) {
	never := make(chan struct{})
	defer close(never)
	wait := func() (string, error) {
		<-never
		return "", nil
	}
	interrupted := errors.New("interrupted")
	ctx, end := context.WithCancelCause(context.Background())
	time.AfterFunc(10*time.Millisecond, func() { end(interrupted) })
	if _, err := typed(ctx, wait); err != interrupted {
		t.Errorf("a prompt whose context ended = %v", err)
	}
	if answer, err := typed(context.Background(), func() (string, error) { return "answer", nil }); answer != "answer" || err != nil {
		t.Errorf("an answered prompt = %q, %v", answer, err)
	}
}

func TestTheAccountTellsTheHomeThatTheEnvironmentOmits(t *testing.T) {
	account, err := user.Current()
	if err != nil || account.HomeDir == "" {
		t.Skip("this account has no home directory on record")
	}
	t.Setenv("HOME", "")
	if got, want := DefaultConfig(), filepath.Join(account.HomeDir, configFile); got != want {
		t.Errorf("DefaultConfig = %s, want %s", got, want)
	}
	if got, want := Expand("~/key"), filepath.Join(account.HomeDir, "key"); got != want {
		t.Errorf("Expand = %s, want %s", got, want)
	}
}

func TestEndpointAddress(t *testing.T) {
	ctx := context.Background()
	if host, port, err := EndpointAddress(ctx, "127.0.0.1:2223"); err != nil || host != "127.0.0.1" || port != 2223 {
		t.Errorf("= %s, %d, %v", host, port, err)
	}
	if host, port, err := EndpointAddress(ctx, "[::1]:22"); err != nil || host != "::1" || port != 22 {
		t.Errorf("= %s, %d, %v", host, port, err)
	}
	for _, bad := range []string{"", "127.0.0.1", "user@127.0.0.1:22", "127.0.0.1:22/path", "127.0.0.1:port", ":22", "127.0.0.1:0", "127.0.0.1:65536"} {
		if _, _, err := EndpointAddress(ctx, bad); err == nil {
			t.Errorf("EndpointAddress(%q) succeeded", bad)
		}
	}
}

func TestProfiles(t *testing.T) {
	for name, ok := range map[string]bool{"": true, "work": true, "a_b-2": true, "-x": false, "a/b": false, strings.Repeat("a", 65): false} {
		if _, err := Name(name); (err == nil) != ok {
			t.Errorf("Name(%q) = %v", name, err)
		}
	}
	config := filepath.Join(t.TempDir(), "client.json")
	if _, err := LoadLaunch(config, "default"); err == nil || err.Error() != "run perimeter setup first for this profile" {
		t.Errorf("without a configuration: %v", err)
	}
	state.Write(config, []byte(`{"launch_profiles": {"old": {"version": 2}}, "profiles": {"none": null}}`))
	if _, err := LoadLaunch(config, "old"); err == nil || !strings.Contains(err.Error(), "older Perimeter") {
		t.Errorf("an older profile: %v", err)
	}
	if _, err := LoadClient(config, "none"); err == nil || !strings.HasPrefix(err.Error(), `cannot load profile "none" from `) {
		t.Errorf("a null profile: %v", err)
	}
	empty := filepath.Join(t.TempDir(), "client.json")
	state.Write(empty, []byte(`{"launch_profiles": null}`))
	c, err := readConfig(empty)
	if err == nil {
		err = saveLaunch(empty, c, "default", Launch{Version: launchVersion})
	}
	if _, loadErr := LoadLaunch(empty, "default"); err != nil || loadErr != nil {
		t.Errorf("a profile saved over null: %v, %v", err, loadErr)
	}
	// Others must not be able to read the configuration, which names where the owner key is.
	os.Chmod(config, 0o644)
	if _, err := LoadLaunch(config, "old"); err == nil || !strings.Contains(err.Error(), "owner-only") {
		t.Errorf("a readable configuration: %v", err)
	}

	link := filepath.Join(t.TempDir(), "link")
	target := t.TempDir()
	os.Symlink(target, link)
	if got := Resolve(filepath.Join(link, "missing", "file")); got != filepath.Join(Resolve(target), "missing", "file") {
		t.Errorf("Resolve = %s", got)
	}
}
