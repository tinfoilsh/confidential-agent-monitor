package config

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/tinfoilsh/confidential-agent-monitor/connector/catalog"
)

// ActionNode is one action of a connection's tree, which is the same for every identity.
type ActionNode struct {
	Key     string   `json:"key"`
	Title   string   `json:"title"`
	Effects []string `json:"effects"`
	// The most values of each kind of resource any of its operations names; a resource block with up to that many decides them.
	Depth    map[string]int `json:"depth,omitempty"`
	Children []ActionNode   `json:"children,omitempty"`
}

type ResolvedNode struct {
	Key     string   `json:"key"`
	Title   string   `json:"title"`
	Effects []string `json:"effects"`
	Setting
	Children []ResolvedNode `json:"children,omitempty"`
}

func (c *Config) titles(connection string) map[string]string {
	preset := c.Preset(connection)
	titles := map[string]string{}
	if preset == nil {
		return titles
	}
	for key, action := range preset.Catalog.Actions {
		titles[key] = action.Title
	}
	for _, o := range c.operations[connection] {
		titles[o.Operation.Action] = cmp.Or(o.Title, titles[o.Operation.Action], o.Operation.Action)
	}
	return titles
}

func segmentTitle(segment string) string {
	return strings.ToUpper(segment[:min(1, len(segment))]) + strings.NewReplacer("_", " ", "-", " ").Replace(segment[min(1, len(segment)):])
}

func (c *Config) actionTree(connection string) []ActionNode {
	preset := c.Preset(connection)
	if preset == nil {
		return nil
	}
	titles := c.titles(connection)
	effects := map[string]map[string]bool{}
	add := func(key string, list []string) {
		for _, a := range catalog.Lineage(key) {
			if effects[a] == nil {
				effects[a] = map[string]bool{}
			}
			for _, e := range list {
				effects[a][e] = true
			}
		}
	}
	for key := range titles {
		add(key, nil)
	}
	depth := map[string]map[string]int{}
	for _, o := range c.operations[connection] {
		add(o.Operation.Action, o.Operation.Effects)
		for _, r := range o.Resources {
			for _, a := range catalog.Lineage(o.Operation.Action) {
				if depth[a] == nil {
					depth[a] = map[string]int{}
				}
				depth[a][r.Kind] = max(depth[a][r.Kind], len(r.Name))
			}
		}
	}
	for _, key := range slices.Collect(maps.Keys(effects)) {
		if op := preset.Catalog.Resolve("", key, nil); op != nil {
			add(key, op.Effects)
		}
	}
	children := map[string][]string{}
	for key := range effects {
		parent := ""
		if i := strings.LastIndexByte(key, '.'); i >= 0 {
			parent = key[:i]
		}
		children[parent] = append(children[parent], key)
	}
	var build func(parent string) []ActionNode
	build = func(parent string) []ActionNode {
		var nodes []ActionNode
		for _, key := range slices.Sorted(slices.Values(children[parent])) {
			title, named := titles[key]
			if !named {
				title = segmentTitle(key[strings.LastIndexByte(key, '.')+1:])
			}
			nodes = append(nodes, ActionNode{Key: key, Title: cmp.Or(title, key), Effects: slices.Sorted(maps.Keys(effects[key])), Depth: depth[key], Children: build(key)})
		}
		return nodes
	}
	return build("")
}

func (t tiers) setting(n ActionNode) Setting {
	return strictest(t.modes(catalog.Lineage(n.Key), n.Effects))
}

func (t tiers) tree(nodes []ActionNode) []ResolvedNode {
	var resolved []ResolvedNode
	for _, n := range nodes {
		resolved = append(resolved, ResolvedNode{Key: n.Key, Title: n.Title, Effects: n.Effects, Setting: t.setting(n), Children: t.tree(n.Children)})
	}
	return resolved
}

// indexed lists each node's setting, depth first, as an index into settings, which holds each distinct setting once.
func (t tiers) indexed(nodes []ActionNode) (settings []Setting, indexes []int) {
	var walk func([]ActionNode)
	walk = func(nodes []ActionNode) {
		for _, n := range nodes {
			s := t.setting(n)
			i := slices.Index(settings, s)
			if i < 0 {
				i, settings = len(settings), append(settings, s)
			}
			indexes = append(indexes, i)
			walk(n.Children)
		}
	}
	walk(nodes)
	return settings, indexes
}
