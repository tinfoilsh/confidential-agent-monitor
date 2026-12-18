package mcp_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/tinfoilsh/confidential-agent-monitor/connector/mcp"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
)

// A pinned tool names the resources its declared arguments give, and a tool the preset lists as unscoped names none.
func TestToolsNameResources(t *testing.T) {
	setup, err := mcp.Parse(json.RawMessage(`{"url":"https://mcp.test","pin":{"tools":[
		{"name":"get","inputSchema":{"type":"object","properties":{"owner":{"type":"string"},"repo":{"type":"string"}}}},
		{"name":"search","inputSchema":{"type":"object","properties":{"owner":{"type":"string"},"repo":{"type":"string"}}}},
		{"name":"list","inputSchema":{"type":"object","properties":{"owner":{"type":"string"}}}}]}}`),
		json.RawMessage(`{"resources":{"organization":{"names":["{owner}"]},"repository":{"names":["{owner}/{repo}"],"parent":"organization"}},
		"mcp":{"scope":{"owner":{"at":"/owner","optional":true},"repo":{"at":"/repo","optional":true}},"unscoped":["search"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	for tool, want := range map[string][]facts.Resource{
		"get":    {{Kind: "repository", Name: "acme/api"}},
		"search": nil,
		"list":   {{Kind: "organization", Name: "acme"}},
	} {
		o, err := (&mcp.Request{Tool: tool, Arguments: json.RawMessage(`{"owner":"acme","repo":"api"}`)}).Describe(setup)
		if err != nil || !slices.Equal(o.Resources, want) {
			t.Errorf("%s acts on %v (%v), want %v", tool, o.Resources, err, want)
		}
	}
}
