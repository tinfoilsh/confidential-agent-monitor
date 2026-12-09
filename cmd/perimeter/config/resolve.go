package config

import (
	"cmp"
	"fmt"
	"maps"
	"slices"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/tinfoilsh/confidential-agent-monitor/connector/catalog"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"github.com/tinfoilsh/confidential-agent-monitor/core/tomledit"
)

type Mode string

const (
	ModeOff   Mode = "off"
	ModeAsk   Mode = "ask"
	ModeAllow Mode = "allow"
)

var modeRank = map[Mode]int{ModeOff: 0, ModeAsk: 1, ModeAllow: 2}

func (m Mode) valid() bool { _, ok := modeRank[m]; return ok }

// Equal modes order by source path, so a report names the same source whatever order they arrive in.
func compareSettings(a, b Setting) int {
	return cmp.Or(cmp.Compare(modeRank[a.Mode], modeRank[b.Mode]), cmp.Compare(a.From, b.From))
}

type Level string

const (
	LevelOff   Level = "off"
	LevelRead  Level = "read"
	LevelAsk   Level = "ask"
	LevelAllow Level = "allow"
)

var accessLevels = []Level{LevelOff, LevelRead, LevelAsk, LevelAllow}

type Setting struct {
	Mode Mode   `json:"mode"`
	From string `json:"from"`
}

type Resolved struct {
	Reaches bool               `json:"reaches"`
	Level   Level              `json:"level"`
	Effects map[string]Setting `json:"effects"`
	Actions map[string]Setting `json:"actions,omitempty"`
	Tree    []ResolvedNode     `json:"tree,omitempty"`
}

// The first part may already be a path, so it is not quoted.
func tomlPath(path string, keys ...string) string { return path + "." + tomledit.Path(keys...) }

// Every effect, so a more specific level replaces a less specific one entirely.
// Read and up allow what needs no trust; read refuses the rest.
func levelMode(level Level, effect string) (Mode, bool) {
	t, known := Vocabulary[effect]
	switch {
	case !known || level == "":
		return "", false
	case level == LevelOff:
		return ModeOff, true
	case !t.Integrity:
		return ModeAllow, true
	case level == LevelRead:
		return ModeOff, true
	case level == LevelAsk:
		return ModeAsk, true
	}
	return ModeAllow, true
}

func (c *Config) accessPath(identity, connection string) string {
	if _, declared := c.Identities[identity]; declared {
		return tomlPath("identities", identity, "connections", connection)
	}
	return tomlPath("groups", GlobalGroup, "connections", connection)
}

type block struct {
	path   string
	access Access
}

// The most specific key decides: an action before an effect, and pay.metered before pay.
func (b block) cover(lineage []string, effect string, actions map[string]Setting) (Setting, bool) {
	for _, a := range lineage {
		if m, ok := b.access.Actions[a]; ok {
			return Setting{m, tomlPath(b.path, "actions", a)}, true
		}
	}
	for _, e := range catalog.Lineage(effect) {
		if m, ok := b.access.Effects[e]; ok {
			return Setting{m, tomlPath(b.path, "effects", e)}, true
		}
	}
	// An admission has no action, so any action the block names that resolves to anything but off admits it.
	if len(lineage) == 0 && effect == "session" && slices.ContainsFunc(slices.Collect(maps.Keys(b.access.Actions)), func(a string) bool { return actions[a].Mode != ModeOff }) {
		return Setting{ModeAllow, tomlPath(b.path, "actions")}, true
	}
	m, ok := levelMode(b.access.Level, effect)
	return Setting{m, tomlPath(b.path, "level")}, ok
}

type tiers struct {
	blocks  [][]block
	actions map[string]Setting
	unset   string
	reaches bool
}

func (t tiers) modes(lineage, effects []string) map[string]Setting {
	// An action with no known effects is decided as an unrecognized request is.
	if len(effects) == 0 {
		effects = []string{EffectUnknown}
	}
	modes := map[string]Setting{}
	for _, e := range effects {
		s, covered := Setting{ModeOff, t.unset}, false
		for _, tier := range t.blocks {
			// Within a tier the most permissive block decides.
			for _, b := range tier {
				if m, ok := b.cover(lineage, e, t.actions); ok && (!covered || compareSettings(m, s) > 0) {
					s, covered = m, true
				}
			}
			if covered {
				break
			}
		}
		modes[e] = s
	}
	return modes
}

func strictest(settings map[string]Setting) Setting {
	return slices.MinFunc(slices.Collect(maps.Values(settings)), compareSettings)
}

// The effect only lets the catalog resolve the action, so every lineage is the catalog's own.
// A request for an action carries its listed operations' effects where it has any, else the catalog's.
func (c *Config) ResolveAction(connection, action string) *facts.Operation {
	preset := c.Preset(connection)
	if preset == nil {
		return nil
	}
	var effects []string
	for _, o := range c.operations[connection] {
		if o.Operation.Action == action {
			effects = append(effects, o.Operation.Effects...)
		}
	}
	return preset.Catalog.Resolve("", action, effects)
}

// A rule that allows is its identity's most specific access.
func (c *Config) tiersFor(identity string, groups []string, connection string, rules map[string]Rule) tiers {
	t := tiers{unset: c.accessPath(identity, connection)}
	var grants []block
	for id, r := range rules {
		if r.Allow {
			grants = append(grants, block{tomlPath("identities", identity, "rules", id), Access{Actions: map[string]Mode{r.Action: ModeAllow}}})
		}
	}
	t.blocks = append(t.blocks, grants)
	if a, ok := c.Identities[identity].Connections[connection]; ok {
		t.blocks = append(t.blocks, []block{{tomlPath("identities", identity, "connections", connection), a}})
	}
	var bundles []block
	for _, g := range groups {
		if a, ok := c.Groups[g].Connections[connection]; ok {
			bundles = append(bundles, block{tomlPath("groups", g, "connections", connection), a})
		}
	}
	t.blocks = append(t.blocks, bundles)
	if a, ok := c.Groups[GlobalGroup].Connections[connection]; ok {
		t.blocks = append(t.blocks, []block{{tomlPath("groups", GlobalGroup, "connections", connection), a}})
	}
	t.actions = c.actionSettings(t, connection)
	for e := range Vocabulary {
		t.reaches = t.reaches || t.modes(nil, []string{e})[e].Mode != ModeOff
	}
	for _, s := range t.actions {
		t.reaches = t.reaches || s.Mode != ModeOff
	}
	return t
}

func (c *Config) actionSettings(t tiers, connection string) map[string]Setting {
	actions := map[string]Setting{}
	for _, b := range slices.Concat(t.blocks...) {
		for a := range b.access.Actions {
			var effects []string
			if op := c.ResolveAction(connection, a); op != nil {
				effects = op.Effects
			}
			actions[a] = strictest(t.modes(catalog.Lineage(a), effects))
		}
	}
	return actions
}

func (c *Config) Resolve(identity string, groups []string, connection string) Resolved {
	r, t := c.resolve(identity, groups, connection)
	r.Tree = t.tree(c.actionTree(connection))
	return r
}

func (c *Config) resolve(identity string, groups []string, connection string) (Resolved, tiers) {
	t := c.tiersFor(identity, groups, connection, nil)
	r := Resolved{Reaches: t.reaches || c.Reaches(identity, groups, connection), Level: t.level(), Effects: map[string]Setting{}, Actions: t.actions}
	for e := range Vocabulary {
		maps.Copy(r.Effects, t.modes(nil, []string{e}))
	}
	return r, t
}

// The most specific tier with a level decides it; within a tier the most permissive block does.
func (t tiers) level() Level {
	for _, tier := range t.blocks {
		rank := -1
		for _, b := range tier {
			rank = max(rank, slices.Index(accessLevels, b.access.Level))
		}
		if rank >= 0 {
			return accessLevels[rank]
		}
	}
	return LevelOff
}

func (c *Config) Reaches(identity string, groups []string, connection string) bool {
	return c.tiersFor(identity, groups, connection, c.LiveRules(identity, connection)).reaches
}

// A session opens on any live rule that allows; each request in it needs the rules that cover it.
func (c *Config) EffectModes(identity string, groups []string, connection string, op *facts.Operation, kind string, rules map[string]Rule) map[string]Setting {
	if kind == KindAdmission {
		return c.tiersFor(identity, groups, connection, c.LiveRules(identity, connection)).modes(nil, []string{"session"})
	}
	t := c.tiersFor(identity, groups, connection, rules)
	effects, lineage := []string{EffectUnknown}, []string(nil)
	if op != nil && len(op.Effects) != 0 {
		effects, lineage = op.Effects, catalog.Lineage(op.Action)
	}
	return t.modes(lineage, effects)
}

func (c *Config) ruleOperation(r Rule) *facts.Operation {
	_, ok := c.Connection(r.Connection)
	preset := c.Preset(r.Connection)
	if !ok || preset == nil {
		return nil
	}
	if o, listed := c.operations[r.Connection][r.Operation]; listed && o.Operation.Action == r.Action {
		return preset.Catalog.Resolve(r.Operation, r.Action, o.Operation.Effects)
	}
	// A connection with listed operations recognizes no other operation.
	if c.operations[r.Connection] != nil {
		return nil
	}
	return preset.Catalog.Resolve(r.Operation, r.Action, nil)
}

func (c *Config) Staleness(r Rule) string {
	conn, exists := c.Connection(r.Connection)
	switch {
	case r.Version != FactsVersion:
		return fmt.Sprintf("saved at facts version %d; this Perimeter is at %d", r.Version, FactsVersion)
	case !exists:
		return fmt.Sprintf("connection %s no longer exists", r.Connection)
	case r.Operation != "" && c.ruleOperation(r) == nil:
		return fmt.Sprintf("operation %s no longer resolves in preset %s", r.Operation, conn.Preset)
	}
	return ""
}

// Judged as staleRules judges them, so a rule the views report as stale never waives.
func (c *Config) LiveRules(identity, connection string) map[string]Rule {
	live := map[string]Rule{}
	for id, r := range c.Identities[identity].Rules {
		parts := r.Parts()
		stale := slices.ContainsFunc(parts, func(part Rule) bool { return c.Staleness(part) != "" })
		for i, part := range parts {
			if part.Connection == connection && (r.Enabled == nil || *r.Enabled) && !stale && !r.Expired() {
				live[partKey(id, i)] = part
			}
		}
	}
	return live
}

// Each part of a rule counts its uses, the first under the rule's own name.
func partKey(rule string, part int) string {
	if part == 0 {
		return rule
	}
	return fmt.Sprintf("%s/%d", rule, part)
}

// A rule covers its action and every action beneath it, narrowed by the operation, scope and parameters it names.
func (r Rule) Covers(op *facts.Operation, scope, parameters map[string]any) bool {
	covers := op != nil && slices.Contains(catalog.Lineage(op.Action), r.Action) && (r.Operation == "" || r.Operation == op.ID) && (r.Scope == nil || equal(r.Scope, scope))
	for name, value := range r.Parameters {
		given, pinned := parameters[name]
		covers = covers && pinned && equal(value, given)
	}
	return covers
}

// Values compare as they do in Rego, where 1 equals 1.0 and a number keeps every digit.
func equal(a, b any) bool {
	x, errA := ast.InterfaceToValue(a)
	y, errB := ast.InterfaceToValue(b)
	return errA == nil && errB == nil && x.Compare(y) == 0
}

func (c *Config) staleRules() map[string]map[string]string {
	stale := map[string]map[string]string{}
	for name, id := range c.Identities {
		for rule, r := range id.Rules {
			for _, part := range r.Parts() {
				if reason := c.Staleness(part); reason != "" {
					if stale[name] == nil {
						stale[name] = map[string]string{}
					}
					stale[name][rule] = reason
				}
			}
		}
	}
	return stale
}
