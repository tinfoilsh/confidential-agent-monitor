package vm

import "testing"

func TestAgentsKeepTheirOrder(t *testing.T) {
	agents := Agents()
	if len(agents) == 0 || agents[0].Name != "claude" {
		t.Fatalf("agents = %+v", agents)
	}
	opencode, ok := FindAgent("opencode")
	if !ok || len(opencode.Via) != 2 || opencode.Via[0].Preset != "anthropic" || opencode.Via[1].Key != "OPENAI_API_KEY" {
		t.Fatalf("opencode = %+v", opencode)
	}
	if claude, _ := FindAgent("claude"); len(claude.MCP) != 2 || claude.Env["DISABLE_AUTOUPDATER"] != "1" {
		t.Fatalf("claude = %+v", claude)
	}
}

func TestAssetsArePinned(t *testing.T) {
	manifest := Assets()
	system := manifest.Systems[X86]
	if system.Kernel == nil || system.Image == nil || len(system.Image.SHA256) != 64 {
		t.Fatalf("x86_64 = %+v", system)
	}
	if got := manifest.Location(*system.Image); got != manifest.BaseURL+system.Image.File {
		t.Fatalf("location = %s", got)
	}
	if manifest.Location(manifest.Firecracker) != manifest.Firecracker.URL || manifest.Firecracker.Member == "" {
		t.Fatalf("firecracker = %+v", manifest.Firecracker)
	}
}
