package config

import (
	"encoding/binary"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
)

// The resources of one kind a request acts on, as the policy judges them.
type ResourceGroup struct {
	// The reach of the kind, or else of the nearest kind holding it.
	Reach string `json:"reach,omitempty"`
	// The names no private pattern matches, and those one does, which it matches on the nearest holder of a kind with a reach.
	Names   []string `json:"names,omitempty"`
	Private []string `json:"private,omitempty"`
	// Some resource of the kind is unnamed.
	Unnamed bool `json:"unnamed,omitempty"`
}

// Judge gives each kind of resource the reach of the nearest of it and the kinds holding it that has one, and sets apart
// the names one of the connection's private patterns matches on the resource of that kind.
func (c *Config) Judge(connection string, resources facts.Resources) map[string]ResourceGroup {
	kinds := c.kinds(connection)
	conn, _ := c.Connection(connection)
	judged := map[string]ResourceGroup{}
	for kind, names := range resources {
		at := kind
		for at != "" && kinds[at].Reach == "" {
			at = kinds[at].Parent
		}
		g := ResourceGroup{Reach: kinds[at].Reach}
		for _, name := range names {
			switch {
			case name == "":
				g.Unnamed = true
			case at != "" && slices.ContainsFunc(conn.PolicyOptions.Private, func(pattern string) bool { return c.matches(kinds[at], pattern, kinds.Holder(kind, at, name)) }):
				g.Private = append(g.Private, name)
			default:
				g.Names = append(g.Names, name)
			}
		}
		judged[kind] = g
	}
	return judged
}

// HasPublicKind reports whether resources of some kind the connection's requests act on are public.
func (c *Config) HasPublicKind(connection string) bool {
	return slices.ContainsFunc(slices.Collect(maps.Values(c.kinds(connection))), func(k facts.ResourceKind) bool { return k.Reach == facts.ReachPublic })
}

func (c *Config) kinds(connection string) facts.Kinds {
	if p := c.Preset(connection); p != nil {
		return p.Kinds
	}
	return nil
}

// matches reports whether a pattern covers a named resource, where * matches within a part of its name and ** across parts.
func (c *Config) matches(k facts.ResourceKind, pattern, name string) bool {
	if k.IgnoreCase {
		pattern, name = strings.ToLower(pattern), strings.ToLower(name)
	}
	g, ok := c.patterns[pattern]
	if !ok {
		g, _ = facts.Glob(pattern, '/')
	}
	return name != "" && g != nil && g.Match(name)
}

// compile checks a pattern and keeps it compiled, also in lower case for kinds that ignore case.
func (c *Config) compile(pattern string) error {
	for _, p := range []string{pattern, strings.ToLower(pattern)} {
		g, err := facts.Glob(p, '/')
		if err != nil {
			return err
		}
		c.patterns[p] = g
	}
	return nil
}

// Read as a name, with each ** standing for several parts, a selector is matched by the selectors that cover it.
func selectorResource(kind, selector string) map[string]ResourceGroup {
	return map[string]ResourceGroup{kind: {Names: []string{strings.ReplaceAll(selector, "**", "**/**")}}}
}

func (c *Config) validateResources(at, connection string, resources map[string]map[string]Access) error {
	kinds := c.kinds(connection)
	for kind, selectors := range resources {
		k, ok := kinds[kind]
		if !ok {
			return fmt.Errorf("%s: connection %s names no %s", tomlPath(at, "resources", kind), connection, kind)
		}
		holds := slices.ContainsFunc(slices.Collect(maps.Values(kinds)), func(other facts.ResourceKind) bool { return other.Parent == kind })
		shape, path := k.Parameters[0], k.Path
		for selector, g := range selectors {
			where := tomlPath(at, "resources", kind, selector)
			parts := strings.Split(selector, "/")
			if err := c.compile(selector); err != nil || slices.Contains(parts, "") || len(parts) < len(shape) || len(parts) > len(shape) && !path ||
				strings.Contains(selector, "**") && (!path || strings.Contains(strings.Join(parts[:len(shape)-1], "/"), "**")) {
				return fmt.Errorf("%s: name the %s as %s, where * matches within a part and ** across the parts of a path", where, kind, strings.Join(shape, "/"))
			}
			// Anyone can take a name in an account that is not theirs.
			if (len(parts) > 1 || holds) && strings.Contains(parts[0], "*") && slices.ContainsFunc(parts, func(part string) bool { return strings.Trim(part, "*") != "" }) {
				return fmt.Errorf("%s: write the first part of the %s in full, unless every part is *", where, kind)
			}
			if g.Effects != nil || g.ByResource != nil {
				return fmt.Errorf("%s: a resource is granted by a level and actions only", where)
			}
			if err := validateBlock(where, g); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t tiers) grants() []block {
	var all []block
	for _, b := range slices.Concat(t.blocks...) {
		for kind, selectors := range b.access.ByResource {
			for selector, g := range selectors {
				all = append(all, block{tomlPath(b.path, "resources", kind, selector), g})
			}
		}
	}
	return all
}

// A grant on a resource's own kind decides before one on a kind holding it, then one whose selector has more literal
// characters, then fewer stars, so a selector decides before any that covers it, then the holder's own block before its groups'.
// A resource no grant covers leaves the access the blocks resolve, and resources the same grants cover raise it alike.
func (c *Config) grantsOn(t tiers, connection string, resources map[string]ResourceGroup) tiers {
	type grant struct {
		rank             [4]int
		holder, selector string
		block            block
	}
	kinds := c.kinds(connection)
	var covering []tiers
	for kind, g := range resources {
		var grants []grant
		for level, holder := 0, kind; holder != ""; level, holder = level+1, kinds[holder].Parent {
			for tier, blocks := range t.blocks {
				for _, b := range blocks {
					for selector, a := range b.access.ByResource[holder] {
						rank := [4]int{level, -facts.Specificity(selector), strings.Count(selector, "*"), tier}
						grants = append(grants, grant{rank, holder, selector, block{tomlPath(b.path, "resources", holder, selector), a}})
					}
				}
			}
		}
		if len(grants) == 0 || g.Unnamed {
			return t
		}
		slices.SortFunc(grants, func(a, b grant) int { return slices.Compare(a.rank[:], b.rank[:]) })
		seen := map[string]bool{}
		var hits []int
		var key []byte
		for _, names := range [][]string{g.Names, g.Private} {
			for _, name := range names {
				hits, key = hits[:0], key[:0]
				for i, gr := range grants {
					if c.matches(kinds[gr.holder], gr.selector, kinds.Holder(kind, gr.holder, name)) {
						hits, key = append(hits, i), binary.AppendUvarint(key, uint64(i))
					}
				}
				if len(hits) == 0 {
					return t
				}
				if seen[string(key)] {
					continue
				}
				seen[string(key)] = true
				var sorted [][]block
				for j, i := range hits {
					if j == 0 || grants[i].rank != grants[hits[j-1]].rank {
						sorted = append(sorted, nil)
					}
					sorted[len(sorted)-1] = append(sorted[len(sorted)-1], grants[i].block)
				}
				covering = append(covering, tiers{blocks: sorted})
			}
		}
	}
	t.covering = covering
	return t
}

// Where no resource is named, as when a session opens, any grant may apply.
func (t tiers) anyGrant() tiers {
	t.covering = []tiers{{blocks: [][]block{t.grants()}}}
	return t
}

// Each effect gets the least any resource gets; a request no reviewed operation matched gets the blocks' alone, as it could act on any.
func (t tiers) raise(modes map[string]Setting, lineage, effects []string) map[string]Setting {
	if len(t.covering) == 0 || unmatched(lineage, effects) {
		return modes
	}
	least := map[string]Setting{}
	for _, g := range t.covering {
		for e, s := range g.modes(lineage, effects) {
			if modeRank[s.Mode] <= modeRank[modes[e].Mode] {
				s = modes[e]
			}
			if l, ok := least[e]; !ok || compareSettings(s, l) < 0 {
				least[e] = s
			}
		}
	}
	return least
}

// Each resource's grants only raise the blocks' level, and the least resource decides.
func (t tiers) raiseLevel(level Level) Level {
	rank := slices.Index(accessLevels, level)
	least := rank
	for i, g := range t.covering {
		if r := max(rank, slices.Index(accessLevels, g.level())); i == 0 || r < least {
			least = r
		}
	}
	return accessLevels[least]
}
