package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

type Snapshot struct {
	Instructions string      `json:"instructions,omitempty"`
	Tools        []*sdk.Tool `json:"tools"`
}

func inspect(ctx context.Context, session *sdk.ClientSession) (*Snapshot, error) {
	snap := &Snapshot{Instructions: session.InitializeResult().Instructions}
	for tool, err := range session.Tools(ctx, nil) {
		if err != nil {
			return nil, err
		}
		snap.Tools = append(snap.Tools, tool)
	}
	slices.SortFunc(snap.Tools, func(a, b *sdk.Tool) int { return strings.Compare(a.Name, b.Name) })
	return snap, nil
}

func canonical(tool *sdk.Tool) string {
	b, _ := json.Marshal(tool)
	return string(b)
}

func (pin *Snapshot) pinned() (instructions string, tools map[string]*sdk.Tool) {
	tools = map[string]*sdk.Tool{}
	if pin == nil {
		return "", tools
	}
	for _, t := range pin.Tools {
		tools[t.Name] = t
	}
	return pin.Instructions, tools
}

func (pin *Snapshot) Approved(cur *Snapshot) (ok []*sdk.Tool, blocked []string) {
	instructions, tools := pin.pinned()
	for _, t := range cur.Tools {
		if instructions == cur.Instructions && canonical(tools[t.Name]) == canonical(t) {
			ok = append(ok, t)
		} else {
			blocked = append(blocked, t.Name)
		}
	}
	return ok, blocked
}

type Change struct {
	Kind         string            `json:"kind"`
	Name         string            `json:"name"`
	Instructions bool              `json:"instructions,omitempty"`
	Tool         *sdk.Tool         `json:"tool,omitempty"`
	Fields       map[string]string `json:"fields,omitempty"`
	Text         string            `json:"text,omitempty"`
}

func members(v any) (m map[string]json.RawMessage) {
	raw, _ := json.Marshal(v)
	json.Unmarshal(raw, &m)
	return m
}

// The tool's fields, input schema keywords and parameters that differ from its pinned definition.
func changedFields(prev, cur *sdk.Tool) map[string]string {
	changed := map[string]string{}
	compare := func(prefix string, before, after map[string]json.RawMessage) {
		for key, old := range before {
			if next, has := after[key]; !has {
				changed[prefix+key] = "Removed"
			} else if !bytes.Equal(old, next) {
				changed[prefix+key] = "Changed"
			}
		}
		for key := range after {
			if _, had := before[key]; !had {
				changed[prefix+key] = "Added"
			}
		}
	}
	old, next := members(prev), members(cur)
	oldSchema, newSchema := members(old["inputSchema"]), members(next["inputSchema"])
	oldParameters, newParameters := members(oldSchema["properties"]), members(newSchema["properties"])
	delete(old, "inputSchema")
	delete(next, "inputSchema")
	delete(oldSchema, "properties")
	delete(newSchema, "properties")
	compare("", old, next)
	compare("inputSchema.", oldSchema, newSchema)
	compare("parameter: ", oldParameters, newParameters)
	return changed
}

func (pin *Snapshot) Diff(cur *Snapshot) (changes []Change) {
	instructions, old := pin.pinned()
	if cur.Instructions != instructions {
		changes = append(changes, Change{Kind: "Changed", Instructions: true, Text: cur.Instructions})
	}
	for _, t := range cur.Tools {
		switch prev, seen := old[t.Name]; {
		case !seen:
			changes = append(changes, Change{Kind: "New", Name: t.Name, Tool: t})
		case canonical(prev) != canonical(t):
			changes = append(changes, Change{Kind: "Changed", Name: t.Name, Tool: t, Fields: changedFields(prev, t)})
		}
		delete(old, t.Name)
	}
	for _, name := range slices.Sorted(maps.Keys(old)) {
		changes = append(changes, Change{Kind: "Removed", Name: name, Tool: old[name]})
	}
	return changes
}

func (pin *Snapshot) Expose(cur *Snapshot) ([]*sdk.Tool, string) {
	ok, _ := pin.Approved(cur)
	if len(ok) > 0 {
		return ok, cur.Instructions
	}
	return ok, ""
}

func (pin *Snapshot) Status(cur *Snapshot) json.RawMessage {
	ok, _ := pin.Approved(cur)
	status := map[string]any{"blocked": len(cur.Tools) - len(ok)}
	if len(ok) < len(cur.Tools) {
		status["changes"], status["pin"] = pin.Diff(cur), cur
	}
	details, _ := json.Marshal(status)
	return details
}
