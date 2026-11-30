package config

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/tinfoilsh/confidential-agent-monitor/connector/catalog"
)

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

func (c *Config) tree(connection string, t tiers) []ResolvedNode {
	preset := c.Preset(connection)
	if preset == nil {
		return nil
	}
	titles := c.titles(connection)
	sets := map[string][][]string{}
	add := func(key string, list []string) {
		for _, a := range catalog.Lineage(key) {
			if !slices.ContainsFunc(sets[a], func(s []string) bool { return slices.Equal(s, list) }) {
				sets[a] = append(sets[a], list)
			}
		}
	}
	for key := range titles {
		add(key, nil)
	}
	for _, o := range c.operations[connection] {
		add(o.Operation.Action, o.Operation.Effects)
	}
	for _, key := range slices.Collect(maps.Keys(sets)) {
		if op := preset.Catalog.Resolve("", key, nil); op != nil {
			add(key, op.Effects)
		}
	}
	children := map[string][]string{}
	for key := range sets {
		parent := ""
		if i := strings.LastIndexByte(key, '.'); i >= 0 {
			parent = key[:i]
		}
		children[parent] = append(children[parent], key)
	}
	var build func(parent string) []ResolvedNode
	build = func(parent string) []ResolvedNode {
		var nodes []ResolvedNode
		for _, key := range slices.Sorted(slices.Values(children[parent])) {
			title, named := titles[key]
			if !named {
				title = segmentTitle(key[strings.LastIndexByte(key, '.')+1:])
			}
			n := ResolvedNode{Key: key, Title: cmp.Or(title, key), Children: build(key)}
			// Each operation is decided by the effects it carries together, so a node shows the strictest of them.
			var outcomes []Setting
			for _, set := range sets[key] {
				n.Effects = append(n.Effects, set...)
				// A node without effects is decided as unknown only when nothing beneath it has any.
				if len(set) != 0 || len(sets[key]) == 1 {
					outcomes = append(outcomes, strictest(t.modes(catalog.Lineage(key), set)))
				}
			}
			n.Effects = slices.Compact(slices.Sorted(slices.Values(n.Effects)))
			n.Setting = slices.MinFunc(outcomes, compareSettings)
			nodes = append(nodes, n)
		}
		return nodes
	}
	return build("")
}
