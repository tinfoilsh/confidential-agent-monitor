package config

import (
	"cmp"
	"fmt"
	"maps"
	"slices"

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
	// A request no reviewed operation matched could be any of them, so it gets no more than the strictest of them.
	unmatched *Setting
	// Whether a rule answers an effect's ask, so asking grants as much as allowing.
	waives func(lineage []string, effect string) bool
}

func (t tiers) modes(lineage, effects []string) map[string]Setting {
	// An action with no known effects is decided as an unrecognized request is.
	if len(effects) == 0 {
		effects = []string{EffectUnknown}
	}
	capped := t.unmatched != nil && unmatched(lineage, effects)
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
		if capped && modeRank[t.unmatched.Mode] < modeRank[s.Mode] {
			s = *t.unmatched
		}
		modes[e] = s
	}
	return modes
}

func unmatched(lineage, effects []string) bool {
	return slices.Contains(effects, EffectUnknown) || slices.Equal(lineage, []string{facts.CustomAction})
}

// Only top-level and overridden nodes can be strictest: any other node resolves as its nearest such ancestor, over fewer effects.
func (t tiers) capUnmatched(nodes []ActionNode) tiers {
	anchors := slices.Clone(nodes)
	for _, b := range slices.Concat(t.blocks...) {
		for a := range b.access.Actions {
			anchors = append(anchors, find(nodes, a)...)
		}
	}
	var worst *Setting
	for _, n := range anchors {
		if n.Key == facts.CustomAction {
			continue
		}
		if s := t.setting(n); worst == nil || compareSettings(s, *worst) < 0 {
			worst = &s
		}
	}
	t.unmatched = worst
	return t
}

func find(nodes []ActionNode, key string) []ActionNode {
	for i, a := range slices.Backward(catalog.Lineage(key)) {
		j := slices.IndexFunc(nodes, func(n ActionNode) bool { return n.Key == a })
		switch {
		case j < 0:
			return nil
		case i == 0:
			return nodes[j : j+1]
		}
		nodes = nodes[j].Children
	}
	return nil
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
	r.Tree = t.tree(c.trees[connection])
	return r
}

func (c *Config) resolve(identity string, groups []string, connection string) (Resolved, tiers) {
	t := c.tiersFor(identity, groups, connection, nil).capUnmatched(c.trees[connection])
	r := Resolved{Reaches: c.Reaches(identity, groups, connection), Level: t.level(), Effects: map[string]Setting{}, Actions: t.actions}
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
	if unmatched(lineage, effects) {
		t = t.capUnmatched(c.trees[connection])
	}
	return t.modes(lineage, effects)
}

func (c *Config) ruleOperation(r Cover) *facts.Operation {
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
	if r.Version != FactsVersion {
		return fmt.Sprintf("saved at facts version %d; this Perimeter is at %d", r.Version, FactsVersion)
	}
	for _, cover := range r.Grants {
		conn, exists := c.Connection(cover.Connection)
		switch {
		case !exists:
			return fmt.Sprintf("connection %s no longer exists", cover.Connection)
		case cover.Operation != "" && c.ruleOperation(cover) == nil:
			return fmt.Sprintf("operation %s no longer resolves in preset %s", cover.Operation, conn.Preset)
		}
	}
	return ""
}

// Judged as staleRules judges them, so a rule the views report as stale never waives.
func (c *Config) LiveRules(identity, connection string) map[string]Rule {
	live := map[string]Rule{}
	for id, r := range c.Identities[identity].Rules {
		for i, cover := range r.Grants {
			if cover.Connection == connection && (r.Enabled == nil || *r.Enabled) && c.Staleness(r) == "" && !r.Expired() {
				r.Cover = cover
				live[fmt.Sprintf("%s/%d", id, i)] = r
			}
		}
	}
	return live
}

// A rule covers its action and every action beneath it, narrowed by the operation, scope and parameters it names.
func (r Rule) Covers(op *facts.Operation, scope, parameters map[string]any) bool {
	covers := op != nil && slices.Contains(catalog.Lineage(op.Action), r.Action) && (r.Operation == "" || r.Operation == op.ID) && (r.Scope == nil || facts.Equal(r.Scope, scope))
	for name, value := range r.Parameters {
		given, pinned := parameters[name]
		covers = covers && pinned && facts.Equal(value, given)
	}
	return covers
}

// Exceeds names an access the after policy gives an identity or group beyond both what it had and what p holds without rules.
// A rule it adds or changes is judged as granting everything it covers, as an approval it waives may.
func Exceeds(before, after *Config, p facts.Principal) error {
	for _, connection := range after.connectionNames() {
		tree := after.trees[connection]
		own := before.tiersFor(p.Name, p.Groups, connection, nil).capUnmatched(tree)
		beyond := func(was, now tiers, nodes []ActionNode) string {
			was, now = was.capUnmatched(tree), now.capUnmatched(tree)
			if raised(was, now, own, nil, []string{"session"}) || raised(was, now, own, nil, []string{EffectUnknown}) {
				return "sessions or unrecognized requests"
			}
			return widened(was, now, own, nodes)
		}
		for _, name := range slices.Sorted(maps.Keys(after.Identities)) {
			was, now := before.Identities[name], after.Identities[name]
			standing := after.tiersFor(name, now.Groups, connection, nil)
			standing.waives = waiver(now.Rules, connection)
			if key := beyond(before.tiersFor(name, was.Groups, connection, nil), standing, tree); key != "" {
				return fmt.Errorf("identity %s would get %s on %s beyond your own access", name, key, connection)
			}
			for _, id := range slices.Sorted(maps.Keys(now.Rules)) {
				r := now.Rules[id]
				if old, kept := was.Rules[id]; kept && same(old, r) {
					continue
				}
				for _, cover := range r.Grants {
					if cover.Connection != connection {
						continue
					}
					covered := find(tree, cover.Action)
					if op := after.ruleOperation(cover); cover.Operation != "" && op != nil {
						covered = []ActionNode{{Key: op.Action, Effects: op.Effects}}
					} else if covered == nil {
						covered = []ActionNode{{Key: cover.Action}}
					}
					r.Cover, r.Allow = cover, true
					if key := beyond(before.tiersFor(name, was.Groups, connection, nil), before.tiersFor(name, was.Groups, connection, map[string]Rule{id: r}), covered); key != "" {
						return fmt.Errorf("rule %s would give identity %s %s on %s beyond your own access", id, name, key, connection)
					}
				}
			}
		}
		// A certificate may put a principal in any groups, where another group's block decides what this one leaves to the global group.
		groups, global := maps.Collect(maps.All(before.Groups)), after.groupBlock(GlobalGroup, connection)
		maps.Copy(groups, after.Groups)
		for _, name := range slices.Sorted(maps.Keys(groups)) {
			had, has := before.groupBlock(name, connection), after.groupBlock(name, connection)
			key := beyond(before.tiersFor("", []string{name}, connection, nil), after.tiersFor("", []string{name}, connection, nil), tree)
			if key == "" {
				key = beyond(before.stack(connection, had), after.stack(connection, has), tree)
			}
			if key == "" {
				key = beyond(after.stack(connection, had, global), after.stack(connection, has, global), tree)
			}
			if key != "" {
				return fmt.Errorf("group %s would get %s on %s beyond your own access", name, key, connection)
			}
		}
	}
	return nil
}

func (c *Config) groupBlock(group, connection string) []block {
	if a, ok := c.Groups[group].Connections[connection]; ok {
		return []block{{tomlPath("groups", group, "connections", connection), a}}
	}
	return nil
}

func (c *Config) stack(connection string, blocks ...[]block) tiers {
	t := tiers{blocks: blocks}
	t.actions = c.actionSettings(t, connection)
	return t
}

func widened(was, now, own tiers, nodes []ActionNode) string {
	for _, n := range nodes {
		if raised(was, now, own, catalog.Lineage(n.Key), n.Effects) {
			return n.Key
		}
		if key := widened(was, now, own, n.Children); key != "" {
			return key
		}
	}
	return ""
}

func raised(was, now, own tiers, lineage, effects []string) bool {
	had, held := was.modes(lineage, effects), own.modes(lineage, effects)
	for e, s := range now.modes(lineage, effects) {
		rank, granted := modeRank[s.Mode], modeRank[s.Mode]
		if s.Mode == ModeAsk && now.waives != nil && now.waives(lineage, e) {
			granted = modeRank[ModeAllow]
		}
		if rank > modeRank[had[e].Mode] && granted > modeRank[held[e].Mode] {
			return true
		}
	}
	return false
}

// The ID lib.rego gives the ask of an effect set to ask.
const gapEffect = "effect."

// Whatever a rule narrows its answers to, every request of its actions is taken to carry them.
func waiver(rules map[string]Rule, connection string) func([]string, string) bool {
	return func(lineage []string, effect string) bool {
		for _, r := range rules {
			for _, cover := range r.Grants {
				if cover.Connection == connection && slices.Contains(lineage, cover.Action) && slices.ContainsFunc(r.Requirements, func(q Requirement) bool { return q.ID == gapEffect+effect }) {
					return true
				}
			}
		}
		return false
	}
}

// Reframes reports whether after changes anything besides what identities and groups are granted, which only the owner may.
func Reframes(before, after *Config) bool {
	frame := func(c *Config) Config {
		f := *c
		f.Identities, f.Groups = nil, nil
		return f
	}
	return !same(frame(before), frame(after))
}

// Values compare as the policy encodes them, and one that does not encode compares unequal.
func same(a, b any) bool {
	x, errA := facts.JSON[any](a)
	y, errB := facts.JSON[any](b)
	return errA == nil && errB == nil && facts.Equal(x, y)
}

func (c *Config) staleRules() map[string]map[string]string {
	stale := map[string]map[string]string{}
	for name, id := range c.Identities {
		for rule, r := range id.Rules {
			if reason := c.Staleness(r); reason != "" {
				if stale[name] == nil {
					stale[name] = map[string]string{}
				}
				stale[name][rule] = reason
			}
		}
	}
	return stale
}
