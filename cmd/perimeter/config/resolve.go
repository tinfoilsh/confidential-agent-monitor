package config

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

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
func (b block) cover(lineage []string, effect string) (Setting, bool) {
	// A request no reviewed operation matched could be any of them, so only a level decides it, and every entry caps it.
	if unmatched(lineage, []string{effect}) {
		m, ok := levelMode(b.access.Level, EffectUnknown)
		return Setting{m, tomlPath(b.path, "level")}, ok
	}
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
	// An admission has no action, so any action the block asks for or allows admits it.
	if len(lineage) == 0 && effect == "session" && slices.ContainsFunc(slices.Collect(maps.Values(b.access.Actions)), func(m Mode) bool { return m != ModeOff }) {
		return Setting{ModeAllow, tomlPath(b.path, "actions")}, true
	}
	m, ok := levelMode(b.access.Level, effect)
	return Setting{m, tomlPath(b.path, "level")}, ok
}

type tiers struct {
	blocks [][]block
	unset  string
	// A request no reviewed operation matched could be any of them, so it gets no more than the strictest entry of the access.
	floored bool
	// For each resource a request names, the tiers of the grants that cover it, which only raise what the blocks resolve.
	covering []tiers
}

func (t tiers) modes(lineage, effects []string) map[string]Setting {
	// An action with no known effects is decided as an unrecognized request is.
	if len(effects) == 0 {
		effects = []string{EffectUnknown}
	}
	var ceiling *Setting
	if t.floored && unmatched(lineage, effects) {
		ceiling = floor(t.blocks)
	}
	modes := map[string]Setting{}
	for _, e := range effects {
		s, covered := Setting{ModeOff, t.unset}, false
		for _, tier := range t.blocks {
			// Within a tier the most permissive block decides.
			for _, b := range tier {
				if m, ok := b.cover(lineage, e); ok && (!covered || compareSettings(m, s) > 0) {
					s, covered = m, true
				}
			}
			if covered {
				break
			}
		}
		if ceiling != nil && modeRank[ceiling.Mode] < modeRank[s.Mode] {
			s = *ceiling
		}
		modes[e] = s
	}
	// Each effect gets the least any resource gets; a request no reviewed operation matched gets the blocks' alone, as it could act on any.
	if len(t.covering) != 0 && !unmatched(lineage, effects) {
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
	return modes
}

func unmatched(lineage, effects []string) bool {
	return slices.Contains(effects, EffectUnknown) || slices.Equal(lineage, []string{facts.CustomAction})
}

func floor(blocks [][]block) *Setting {
	var worst *Setting
	for _, b := range slices.Concat(blocks...) {
		for kind, entries := range map[string]map[string]Mode{"actions": b.access.Actions, "effects": b.access.Effects} {
			for key, m := range entries {
				if s := (Setting{m, tomlPath(b.path, kind, key)}); worst == nil || compareSettings(s, *worst) < 0 {
					worst = &s
				}
			}
		}
	}
	return worst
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
	t.blocks = append(t.blocks, ruleBlocks(identity, rules))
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
	t.floored = true
	return t
}

// The resource blocks to which rank gives a rank, given the tier of the block holding each, one tier per rank in rank order.
func (t tiers) grants(rank func(tier int, kind, selector string) ([]int, bool)) [][]block {
	type ranked struct {
		rank []int
		block
	}
	var found []ranked
	for tier, blocks := range t.blocks {
		for _, b := range blocks {
			for kind, selectors := range b.access.Resources {
				for selector, g := range selectors {
					if r, ok := rank(tier, kind, selector); ok {
						found = append(found, ranked{r, block{tomlPath(b.path, "resources", kind, selector), Access{Level: g.Level, Actions: g.Actions}}})
					}
				}
			}
		}
	}
	slices.SortFunc(found, func(a, b ranked) int { return slices.Compare(a.rank, b.rank) })
	var sorted [][]block
	for i, g := range found {
		if i == 0 || !slices.Equal(g.rank, found[i-1].rank) {
			sorted = append(sorted, nil)
		}
		sorted[len(sorted)-1] = append(sorted[len(sorted)-1], g.block)
	}
	return sorted
}

func everyResource(int, string, string) ([]int, bool) { return nil, true }

// Each resource a request names gets the grants that cover it: those on its kind before those on each kind holding it,
// then, part by part, a selector with more characters besides * before one with fewer, and one with fewer runs of *
// before one with more, so a selector decides before any that covers more; then the holder's own block before its groups'.
// No selector covers an unnamed resource, so a request that leaves one unnamed gets its holder's access.
func (c *Config) naming(t tiers, connection string, resources []facts.Resource) tiers {
	kinds := c.kinds(connection)
	for _, x := range resources {
		held := append([]facts.Resource{x}, facts.Ancestors(kinds, x)...)
		t.covering = append(t.covering, tiers{blocks: t.grants(func(tier int, kind, selector string) ([]int, bool) {
			i := slices.IndexFunc(held, func(r facts.Resource) bool { return r.Kind == kind })
			if i < 0 || !kinds[kind].Matches(selector, held[i].Name) {
				return nil, false
			}
			rank := []int{i}
			for _, part := range kinds[kind].Split(selector) {
				rank = append(rank, strings.Count(part, "*")-len(part), len(strings.FieldsFunc(part, func(r rune) bool { return r != '*' })))
			}
			return append(rank, tier), true
		})})
	}
	return t
}

func ruleBlocks(identity string, rules map[string]Rule) []block {
	var grants []block
	for id, r := range rules {
		if r.Allow {
			grants = append(grants, block{tomlPath("identities", identity, "rules", id), Access{Actions: map[string]Mode{r.Action: ModeAllow}}})
		}
	}
	return grants
}

func (c *Config) actionSettings(t tiers, connection string) map[string]Setting {
	// A configured action lists its own setting, whatever caps an unrecognized request.
	t.floored = false
	actions := map[string]Setting{}
	for _, b := range slices.Concat(slices.Concat(t.blocks...), slices.Concat(t.grants(everyResource)...)) {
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
	r, t := c.resolve(identity, groups, connection, nil)
	r.Tree = t.tree(c.trees[connection])
	return r
}

func (c *Config) resolve(identity string, groups []string, connection string, resources []facts.Resource) (Resolved, tiers) {
	t := c.naming(c.tiersFor(identity, groups, connection, nil), connection, resources)
	r := Resolved{Reaches: c.Reaches(identity, groups, connection), Level: t.level(), Effects: map[string]Setting{}, Actions: c.actionSettings(t, connection)}
	for e := range Vocabulary {
		maps.Copy(r.Effects, t.modes(nil, []string{e}))
	}
	return r, t
}

// The most specific tier with a level decides it; within a tier the most permissive block does. Each resource's grants
// only raise it, and the least resource decides.
func (t tiers) level() Level {
	rank := 0
	for _, tier := range t.blocks {
		decided := -1
		for _, b := range tier {
			decided = max(decided, slices.Index(accessLevels, b.access.Level))
		}
		if decided >= 0 {
			rank = decided
			break
		}
	}
	least := rank
	for i, g := range t.covering {
		if r := max(rank, slices.Index(accessLevels, g.level())); i == 0 || r < least {
			least = r
		}
	}
	return accessLevels[least]
}

func (c *Config) Reaches(identity string, groups []string, connection string) bool {
	t := c.tiersFor(identity, groups, connection, c.LiveRules(identity, connection))
	t.covering = []tiers{{blocks: t.grants(everyResource)}}
	settings := slices.Collect(maps.Values(c.actionSettings(t, connection)))
	for e := range Vocabulary {
		settings = append(settings, t.modes(nil, []string{e})[e])
	}
	return slices.ContainsFunc(settings, func(s Setting) bool { return s.Mode != ModeOff })
}

// A session opens on any live rule that allows or resource block; each request in it needs the ones that cover it.
func (c *Config) EffectModes(identity string, groups []string, connection string, op *facts.Operation, kind string, rules map[string]Rule, resources []facts.Resource) map[string]Setting {
	if kind == KindAdmission {
		rules = c.LiveRules(identity, connection)
	}
	return c.HeldModes(identity, groups, connection, op, kind, rules, resources)
}

// HeldModes count only the rules given, a session's too.
func (c *Config) HeldModes(identity string, groups []string, connection string, op *facts.Operation, kind string, rules map[string]Rule, resources []facts.Resource) map[string]Setting {
	t := c.tiersFor(identity, groups, connection, rules)
	if kind == KindAdmission {
		t.covering = []tiers{{blocks: t.grants(everyResource)}}
		return t.modes(nil, []string{"session"})
	}
	effects, lineage := []string{EffectUnknown}, []string(nil)
	if op != nil && len(op.Effects) != 0 {
		effects, lineage = op.Effects, catalog.Lineage(op.Action)
	}
	return c.naming(t, connection, resources).modes(lineage, effects)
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
func Exceeds(before, after *Config, p facts.Principal) error {
	for _, connection := range after.connectionNames() {
		writer := before.tiersFor(p.Name, p.Groups, connection, nil)
		beyond := func(who string, answers map[string]Rule, was, now tiers) error {
			d := delta{was, now, writer, answers, connection}
			key := d.widens(after.trees[connection])
			if d.raises(nil, []string{"session"}) || d.raises(nil, []string{EffectUnknown}) {
				key = "sessions or unrecognized requests"
			}
			if key == "" {
				return nil
			}
			return fmt.Errorf("%s would get %s on %s beyond your own access", who, key, connection)
		}
		// A certificate may join a block to any groups, so it is judged alone, and its strictest entry caps unrecognized requests whatever it joins.
		joinable := func(who string, answers map[string]Rule, was, now tiers) error {
			if err := beyond(who, answers, was, now); err != nil {
				return err
			}
			if loosened(was, now, writer) {
				return fmt.Errorf("%s would get unrecognized requests on %s beyond your own access", who, connection)
			}
			return nil
		}
		// Exceeds does not weigh resource blocks, and removing one can widen access as adding one can, so only the owner changes them.
		rescoped := func(who string, was, now tiers) error {
			had, has := slices.Concat(was.grants(everyResource)...), slices.Concat(now.grants(everyResource)...)
			in := func(blocks []block, g block) bool {
				return slices.ContainsFunc(blocks, func(h block) bool { return h.path == g.path && same(h.access, g.access) })
			}
			for _, g := range slices.Concat(had, has) {
				if !in(had, g) || !in(has, g) {
					return fmt.Errorf("%s would change the access of %s, which only the owner can", who, g.path)
				}
			}
			return nil
		}
		// Every group's block in one tier gives the most any mix of groups can.
		var anyGroup []block
		for _, g := range after.Groups {
			anyGroup = append(anyGroup, block{access: g.Connections[connection]})
		}
		for _, name := range slices.Sorted(maps.Keys(after.Identities)) {
			was, now := before.Identities[name], after.Identities[name]
			// A rule added or changed grants all of its actions, as an approval it waives may.
			granted := map[string]Rule{}
			for id, r := range now.Rules {
				if old, kept := was.Rules[id]; kept && same(old, r) {
					continue
				}
				for i, cover := range r.Grants {
					if cover.Connection == connection {
						r.Cover, r.Allow = cover, true
						granted[fmt.Sprint(id, "/", i)] = r
					}
				}
			}
			who, prior := "identity "+name, before.tiersFor(name, was.Groups, connection, nil)
			err := cmp.Or(rescoped(who, prior, after.tiersFor(name, now.Groups, connection, nil)), beyond(who, now.Rules, prior, after.tiersFor(name, now.Groups, connection, granted)))
			if now.Certificate {
				had, has := []block{{access: was.Connections[connection]}}, []block{{access: now.Connections[connection]}}
				// What its block stops covering falls to its groups, uncapped, as a principal joins only some of them.
				err = cmp.Or(err, beyond(who, now.Rules, tiers{blocks: [][]block{had, anyGroup}}, tiers{blocks: [][]block{has, anyGroup}}))
				err = cmp.Or(err, joinable(who, now.Rules, alone(had), alone(ruleBlocks(name, granted), has)))
			}
			if err != nil {
				return err
			}
		}
		// A certificate identity may be in any group, so its rules may answer any group's asks.
		answers := map[string]Rule{}
		for name, identity := range after.Identities {
			if identity.Certificate {
				for id, r := range identity.Rules {
					answers[name+"/"+id] = r
				}
			}
		}
		groups := maps.Collect(maps.All(before.Groups))
		maps.Copy(groups, after.Groups)
		for _, name := range slices.Sorted(maps.Keys(groups)) {
			who := "group " + name
			had, has := []block{{access: before.Groups[name].Connections[connection]}}, []block{{access: after.Groups[name].Connections[connection]}}
			was, now := before.tiersFor("", []string{name}, connection, nil), after.tiersFor("", []string{name}, connection, nil)
			err := cmp.Or(rescoped(who, was, now), beyond(who, answers, was, now))
			if err = cmp.Or(err, joinable(who, answers, alone(had), alone(has))); err != nil {
				return err
			}
		}
	}
	return nil
}

// Tiers with nothing beneath them, as when another of a principal's groups decides what they leave out.
func alone(stack ...[]block) tiers {
	return tiers{blocks: stack, floored: true}
}

func loosened(was, now, writer tiers) bool {
	rank := func(s *Setting) int {
		if s == nil {
			return modeRank[ModeAllow]
		}
		return modeRank[s.Mode]
	}
	return rank(floor(now.blocks)) > max(rank(floor(was.blocks)), modeRank[writer.modes(nil, []string{EffectUnknown})[EffectUnknown].Mode])
}

// One stack of a principal's blocks before and after a write, held against the writer's own.
type delta struct {
	was, now, writer tiers
	// Rules that may answer an effect's ask on the connection, so asking grants as much as allowing.
	answers    map[string]Rule
	connection string
}

func (d delta) widens(nodes []ActionNode) string {
	for _, n := range nodes {
		if d.raises(catalog.Lineage(n.Key), n.Effects) {
			return n.Key
		}
		if key := d.widens(n.Children); key != "" {
			return key
		}
	}
	return ""
}

func (d delta) raises(lineage, effects []string) bool {
	had, held := d.was.modes(lineage, effects), d.writer.modes(lineage, effects)
	for e, s := range d.now.modes(lineage, effects) {
		gets := s.Mode
		if gets == ModeAsk && d.answered(lineage, e) {
			gets = ModeAllow
		}
		if modeRank[s.Mode] > modeRank[had[e].Mode] && modeRank[gets] > modeRank[held[e].Mode] {
			return true
		}
	}
	return false
}

// The ID lib.rego gives the ask of an effect set to ask.
const gapEffect = "effect."

// Whatever a rule narrows its answers to, every request of its actions is taken to carry them.
func (d delta) answered(lineage []string, effect string) bool {
	for _, r := range d.answers {
		for _, cover := range r.Grants {
			if cover.Connection == d.connection && slices.Contains(lineage, cover.Action) && slices.ContainsFunc(r.Requirements, func(q Requirement) bool { return q.ID == gapEffect+effect }) {
				return true
			}
		}
	}
	return false
}

// Reframes reports whether after changes anything besides what identities and groups are granted, which only the owner may.
func Reframes(before, after *Config) bool {
	frame := func(c, other *Config) Config {
		f := *c
		f.Identities, f.Groups = map[string]Identity{}, nil
		for name, id := range c.Identities {
			// Who signs in as an identity, and the groups a certificate adds to, decide whom its grants reach.
			if _, kept := other.Identities[name]; kept {
				f.Identities[name] = Identity{Key: id.Key, Certificate: id.Certificate}
				if id.Certificate {
					f.Identities[name] = Identity{Certificate: true, Groups: slices.Sorted(slices.Values(id.Groups))}
				}
			}
		}
		return f
	}
	for name, id := range before.Identities {
		// A certificate outlives its identity, and its principal would get whatever its groups do.
		if _, kept := after.Identities[name]; id.Certificate && !kept {
			return true
		}
	}
	return !same(frame(before, after), frame(after, before))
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
