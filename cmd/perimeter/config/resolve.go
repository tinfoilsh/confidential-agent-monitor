package config

import (
	"cmp"
	"fmt"
	"maps"
	"path"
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
	// What allowing rules and resource blocks grant only adds to what the blocks resolve.
	grants []block
	unset  string
	// A request no reviewed operation matched could be any of them, so it gets no more than the strictest entry of the access.
	floored bool
}

func (t tiers) all() []block { return append(slices.Concat(t.blocks...), t.grants...) }

func (t tiers) modes(lineage, effects []string) map[string]Setting {
	// An action with no known effects is decided as an unrecognized request is.
	if len(effects) == 0 {
		effects = []string{EffectUnknown}
	}
	var ceiling *Setting
	if t.floored && unmatched(lineage, effects) {
		ceiling = floor(t.all())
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
		for _, b := range t.grants {
			if m, ok := b.cover(lineage, e); ok && modeRank[m.Mode] > modeRank[s.Mode] {
				s = m
			}
		}
		if ceiling != nil && modeRank[ceiling.Mode] < modeRank[s.Mode] {
			s = *ceiling
		}
		modes[e] = s
	}
	return modes
}

func unmatched(lineage, effects []string) bool {
	return slices.Contains(effects, EffectUnknown) || slices.Equal(lineage, []string{facts.CustomAction})
}

func floor(blocks []block) *Setting {
	var worst *Setting
	for _, b := range blocks {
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

// Rules that allow, and the resource blocks scoped accepts, add to the identity's access.
func (c *Config) tiersFor(identity string, groups []string, connection string, rules map[string]Rule, scoped func(scope string) bool) tiers {
	t := tiers{unset: c.accessPath(identity, connection), grants: ruleBlocks(identity, rules)}
	held := func(path string, a Access) block {
		for scope, inner := range a.Resources {
			if scoped != nil && scoped(scope) {
				t.grants = append(t.grants, block{tomlPath(path, "resources", scope), inner})
			}
		}
		return block{path, a}
	}
	if a, ok := c.Identities[identity].Connections[connection]; ok {
		t.blocks = append(t.blocks, []block{held(tomlPath("identities", identity, "connections", connection), a)})
	}
	var bundles []block
	for _, g := range groups {
		if a, ok := c.Groups[g].Connections[connection]; ok {
			bundles = append(bundles, held(tomlPath("groups", g, "connections", connection), a))
		}
	}
	t.blocks = append(t.blocks, bundles)
	if a, ok := c.Groups[GlobalGroup].Connections[connection]; ok {
		t.blocks = append(t.blocks, []block{held(tomlPath("groups", GlobalGroup, "connections", connection), a)})
	}
	slices.SortFunc(t.grants, func(a, b block) int { return cmp.Compare(a.path, b.path) })
	t.floored = true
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
	settle := func(named map[string]Mode) {
		for a := range named {
			var effects []string
			if op := c.ResolveAction(connection, a); op != nil {
				effects = op.Effects
			}
			actions[a] = strictest(t.modes(catalog.Lineage(a), effects))
		}
	}
	for _, b := range t.all() {
		settle(b.access.Actions)
		for _, inner := range b.access.Resources {
			settle(inner.Actions)
		}
	}
	return actions
}

func (c *Config) Resolve(identity string, groups []string, connection string) Resolved {
	r, t := c.resolve(identity, groups, connection, nil)
	r.Tree = t.tree(c.trees[connection])
	return r
}

func (c *Config) resolve(identity string, groups []string, connection string, scoped func(string) bool) (Resolved, tiers) {
	t := c.tiersFor(identity, groups, connection, nil, scoped)
	r := Resolved{Reaches: c.Reaches(identity, groups, connection), Level: t.level(), Effects: map[string]Setting{}, Actions: c.actionSettings(t, connection)}
	for e := range Vocabulary {
		maps.Copy(r.Effects, t.modes(nil, []string{e}))
	}
	return r, t
}

// The most specific tier with a level decides it; within a tier the most permissive block does, and grants only raise it.
func (t tiers) level() Level {
	rank := -1
	for _, tier := range t.blocks {
		for _, b := range tier {
			rank = max(rank, slices.Index(accessLevels, b.access.Level))
		}
		if rank >= 0 {
			break
		}
	}
	for _, b := range t.grants {
		rank = max(rank, slices.Index(accessLevels, b.access.Level))
	}
	return accessLevels[max(rank, 0)]
}

func (c *Config) Reaches(identity string, groups []string, connection string) bool {
	t := c.tiersFor(identity, groups, connection, c.LiveRules(identity, connection), everyScope)
	settings := slices.Collect(maps.Values(c.actionSettings(t, connection)))
	for e := range Vocabulary {
		settings = append(settings, t.modes(nil, []string{e})[e])
	}
	return slices.ContainsFunc(settings, func(s Setting) bool { return s.Mode != ModeOff })
}

func everyScope(string) bool { return true }

// A resource block applies to a request whose resource begins with values its key's globs match.
func within(resource []string) func(string) bool {
	return func(scope string) bool {
		segments := strings.Split(scope, "/")
		return len(segments) <= len(resource) && slices.EqualFunc(segments, resource[:len(segments)], func(pattern, value string) bool {
			ok, _ := path.Match(pattern, value)
			return ok
		})
	}
}

// A request names a resource by the leading levels of its preset's resource scope it carries, such as an owner, then a repo.
func (c *Config) Resource(connection string, parameters map[string]any) []string {
	var segments []string
	for _, name := range c.resourceNames(connection, func(name string) bool { v, _ := parameters[name].(string); return v != "" }) {
		segments = append(segments, parameters[name].(string))
	}
	return segments
}

func (c *Config) resourceNames(connection string, carries func(name string) bool) []string {
	var names []string
	if p := c.Preset(connection); p != nil && p.Resource != nil {
		for _, level := range p.Resource.Scope {
			i := slices.IndexFunc(level, carries)
			if i < 0 {
				break
			}
			names = append(names, level[i])
		}
	}
	return names
}

// A session opens on any live rule that allows or resource block; each request in it needs the ones that cover it.
func (c *Config) EffectModes(identity string, groups []string, connection string, op *facts.Operation, kind string, rules map[string]Rule, resource []string) map[string]Setting {
	if kind == KindAdmission {
		rules = c.LiveRules(identity, connection)
	}
	return c.HeldModes(identity, groups, connection, op, kind, rules, resource)
}

// HeldModes count only the rules given, a session's too.
func (c *Config) HeldModes(identity string, groups []string, connection string, op *facts.Operation, kind string, rules map[string]Rule, resource []string) map[string]Setting {
	if kind == KindAdmission {
		return c.tiersFor(identity, groups, connection, rules, everyScope).modes(nil, []string{"session"})
	}
	t := c.tiersFor(identity, groups, connection, rules, within(resource))
	effects, lineage := []string{EffectUnknown}, []string(nil)
	if op != nil && len(op.Effects) != 0 {
		effects, lineage = op.Effects, catalog.Lineage(op.Action)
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
func Exceeds(before, after *Config, p facts.Principal) error {
	for _, connection := range after.connectionNames() {
		writer := before.tiersFor(p.Name, p.Groups, connection, nil, nil)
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
		// Exceeds does not weigh resource blocks, so a writer other than the owner may only remove them.
		rescoped := func(who string, was, now Access) error {
			for key, a := range now.Resources {
				if !same(was.Resources[key], a) {
					return fmt.Errorf("%s would get access to %s on %s, which only the owner can grant", who, key, connection)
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
			who := "identity " + name
			err := cmp.Or(rescoped(who, was.Connections[connection], now.Connections[connection]), beyond(who, now.Rules, before.tiersFor(name, was.Groups, connection, nil, nil), after.tiersFor(name, now.Groups, connection, granted, nil)))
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
			err := cmp.Or(rescoped(who, had[0].access, has[0].access), beyond(who, answers, before.tiersFor("", []string{name}, connection, nil, nil), after.tiersFor("", []string{name}, connection, nil, nil)))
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
	return rank(floor(now.all())) > max(rank(floor(was.all())), modeRank[writer.modes(nil, []string{EffectUnknown})[EffectUnknown].Mode])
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
