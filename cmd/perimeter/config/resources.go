package config

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
)

// A resource a request acts on, as the policy judges it.
type Resource struct {
	facts.Resource
	// The reach of its kind, or else of the nearest kind holding it.
	Reach string `json:"reach,omitempty"`
	// One of the connection's private patterns matches the nearest of it and the resources holding it whose kind has a reach.
	Private bool `json:"private,omitempty"`
}

// Judge gives each resource the reach of the nearest of its kind and the kinds holding it that has one, and marks it
// private where one of the connection's private patterns matches the resource of that kind.
func (c *Config) Judge(connection string, resources []facts.Resource) []Resource {
	kinds := c.kinds(connection)
	conn, _ := c.Connection(connection)
	var judged []Resource
	for _, r := range resources {
		j := Resource{Resource: r}
		held := append([]facts.Resource{r}, kinds.Ancestors(r)...)
		for depth, kind := 0, r.Kind; kind != ""; depth, kind = depth+1, kinds[kind].Parent {
			if j.Reach = kinds[kind].Reach; j.Reach != "" {
				j.Private = depth < len(held) && slices.ContainsFunc(conn.PolicyOptions.Private, func(pattern string) bool {
					return matches(kinds[kind], pattern, held[depth].Name)
				})
				break
			}
		}
		judged = append(judged, j)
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
func matches(k facts.ResourceKind, pattern, name string) bool {
	if k.IgnoreCase {
		pattern, name = strings.ToLower(pattern), strings.ToLower(name)
	}
	return name != "" && facts.Match(pattern, name, '/')
}

// Read as a name, with each ** standing for several parts, a selector is matched by the selectors that cover it.
func selectorResource(kind, selector string) Resource {
	return Resource{Resource: facts.Resource{Kind: kind, Name: strings.ReplaceAll(selector, "**", "**/**")}}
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
			if _, err := facts.Glob(selector, '/'); err != nil || slices.Contains(parts, "") || len(parts) < len(shape) || len(parts) > len(shape) && !path ||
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
func (c *Config) grantsOn(t tiers, connection string, resources []Resource) tiers {
	kinds := c.kinds(connection)
	for _, x := range resources {
		var sorted [][]block
		for _, h := range append([]facts.Resource{x.Resource}, kinds.Ancestors(x.Resource)...) {
			found := map[[3]int][]block{}
			for tier, blocks := range t.blocks {
				for _, b := range blocks {
					for selector, g := range b.access.ByResource[h.Kind] {
						if matches(kinds[h.Kind], selector, h.Name) {
							rank := [3]int{-facts.Specificity(selector), strings.Count(selector, "*"), tier}
							found[rank] = append(found[rank], block{tomlPath(b.path, "resources", h.Kind, selector), g})
						}
					}
				}
			}
			for _, rank := range slices.SortedFunc(maps.Keys(found), func(a, b [3]int) int { return slices.Compare(a[:], b[:]) }) {
				sorted = append(sorted, found[rank])
			}
		}
		t.covering = append(t.covering, tiers{blocks: sorted})
	}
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
