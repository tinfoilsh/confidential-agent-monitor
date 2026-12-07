package migrate

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/config"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/connections"
	"github.com/tinfoilsh/confidential-agent-monitor/connector/catalog"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"github.com/tinfoilsh/confidential-agent-monitor/core/tomledit"
)

const (
	version4    = 4
	version5    = 5
	legacyFacts = 14
	// The owner policy onboarding wrote before admissions stopped carrying an operation.
	legacyAllowKnown = "package sentinel\n\nallow if input.facts.operation != null\n"
	operationHint    = "admissions carry no operation; test input.facts.kind"
	paidInference    = "allow_paid_inference"
	deviceGroup      = "device"
)

// Level allow asked for these unless an effects table set them.
var legacyAsks = []string{"publish", "pay", config.EffectUnknown}

// Migration keeps the policy as it was before the upgrade, so the first unlock can report what changed.
type Migration struct {
	Policy  string
	Notices []Notice
}

type Notice struct {
	Path string `json:"path"`
	Hint string `json:"hint"`
}

// An effects entry in an access block beats its level, so each block takes what its level and every table in scope made of each effect.
func upgradeV4[F any](plain []byte) ([]byte, *Migration, error) {
	var v4 struct {
		Version int    `json:"version"`
		Policy  string `json:"policy"`
	}
	if err := json.Unmarshal(plain, &v4); err != nil {
		return nil, nil, err
	}
	if v4.Version >= version5 {
		return plain, nil, nil
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(plain, &doc); err != nil {
		return nil, nil, err
	}
	source, err := tomledit.Read(v4.Policy)
	if err != nil {
		return nil, nil, err
	}
	migration, policy := Migration{Policy: v4.Policy}, v4.Policy
	changes := ruleChanges(source)
	presets, err := catalog.Load(catalog.Shipped)
	if err == nil {
		err = catalog.Compose(presets)
	}
	if err != nil {
		return nil, nil, err
	}
	defaults, identities, connections := tomledit.Table(source, "default_access"), tomledit.Table(source, "identities"), tomledit.Table(source, "connections")
	operations, unlisted := map[string]map[string][][]string{}, map[string]func(string) [][]string{}
	for c := range connections {
		if ops, more, err := connectionOperations(presets, c, tomledit.Table(connections, c)); err == nil {
			operations[c], unlisted[c] = ops, more
		}
	}
	reaches := func(level string, actions map[string]any) bool {
		return level != "" && level != "off" || slices.ContainsFunc(slices.Collect(maps.Values(actions)), func(mode any) bool { return mode != string(config.ModeOff) })
	}
	rewrite := func(at []string, identity, block map[string]any, connection, level string, inherits bool) {
		d := tomledit.Table(defaults, connection)
		effects, actions, inherited := map[string]any{}, tomledit.Table(block, "actions"), tomledit.Table(d, "actions")
		reachable := actions
		if inherits {
			reachable = map[string]any{}
			maps.Copy(reachable, inherited)
			maps.Copy(reachable, actions)
		}
		shared, _ := d["level"].(string)
		open, shares := reaches(level, reachable), reaches(shared, inherited)
		legacy := map[string]config.Mode{}
		grantOf := func(o config.Traits) config.Mode {
			switch {
			case level == "" || level == "off" || level == "read" && o.Integrity:
				return config.ModeOff
			case level == "ask" && o.Integrity:
				return config.ModeAsk
			}
			return config.ModeAllow
		}
		for e, o := range config.Vocabulary {
			mode, set := legacyEffect(source, identity, connection, e)
			beneath, under := legacyEffect(source, nil, connection, e)
			grant := grantOf(o)
			legacy[e] = max(grant, mode)
			switch {
			case e == "session":
				// Beneath an identity, default_access answers an admission with its session entry, and an operation too when the identity has no level.
				admit, operate := config.ModeAllow, grant
				if identity != nil && shares && beneath != config.ModeAllow {
					admit = beneath
					if inherits {
						operate = beneath
					}
				}
				if !open {
					admit, mode = config.ModeOff, config.ModeOff
				}
				if admit != mode || operate != max(grant, mode) {
					effects[e] = mode
				}
			// A sub-effect takes its parent's entry, and a model call's is settled below.
			case strings.Contains(e, "."):
			case inherits && under && mode == beneath:
			// Modes sort from most to least permissive, so the greater is the stricter.
			// An inheriting block gets the account table's entries from default_access.
			case set && (inherits || grant != config.ModeOff), !inherits && max(grant, mode) != grant:
				effects[e] = max(grant, mode)
			}
		}
		// Where this block's own pay or generate entry would decide a model call otherwise, it keeps what they made of it.
		was := max(legacy["generate"], legacy["pay.metered"])
		// An inheriting block without its own pay or generate entry decides a model call as default_access does.
		_, ownPay := effects["pay"]
		_, ownGenerate := effects["generate"]
		if carriesModel(operations[connection]) && (!inherits || ownPay || ownGenerate) && was != max(legacy["generate"], legacy["pay"]) {
			effects["pay.metered"] = was
		}
		// The identity's own entries would hide the actions of default_access, which merged with its own.
		if inherits && (len(effects) != 0 || len(actions) != 0) {
			if len(reachable) != len(actions) {
				changes = append(changes, tomledit.Change{Path: slices.Concat(at, []string{"actions"}), Value: reachable})
			}
			actions = reachable
		}
		if len(effects) != 0 {
			changes = append(changes, tomledit.Change{Path: slices.Concat(at, []string{"effects"}), Value: effects})
		} else if block["effects"] != nil {
			changes = append(changes, tomledit.Change{Path: slices.Concat(at, []string{"effects"}), Delete: true})
		}
		ops, guessed := map[string][][]string{}, []string{}
		maps.Copy(ops, operations[connection])
		for action := range actions {
			more := [][]string{slices.DeleteFunc(slices.Collect(maps.Keys(config.Vocabulary)), func(e string) bool { return e == config.EffectUnknown })}
			switch {
			case unlisted[connection] != nil:
				more = unlisted[connection](action)
			// An entry above no listed operation may decide one listed later.
			case slices.ContainsFunc(slices.Collect(maps.Keys(operations[connection])), func(a string) bool { return slices.Contains(catalog.Lineage(a), action) }):
				continue
			}
			ops[action], guessed = slices.Concat(ops[action], more), append(guessed, action)
		}
		restrict := func(effects []string, mode config.Mode) config.Mode {
			for _, e := range effects {
				m, _ := legacyEffect(source, identity, connection, e)
				mode = max(mode, m)
			}
			return mode
		}
		kept := keepRestrictions(actions, ops, restrict)
		if slices.ContainsFunc(guessed, func(a string) bool { _, tightened := kept[a]; return tightened }) {
			migration.Notices = append(migration.Notices, Notice{Path: tomledit.Path(slices.Concat(at, []string{"actions"})...), Hint: "each action whose operations are not all listed keeps the strictest mode any effect they may carry had"})
		}
		for _, action := range slices.Sorted(maps.Keys(kept)) {
			changes = append(changes, tomledit.Change{Path: slices.Concat(at, []string{"actions", action}), Value: string(kept[action])})
		}
	}
	for _, c := range slices.Sorted(maps.Keys(defaults)) {
		level, _ := tomledit.Table(defaults, c)["level"].(string)
		rewrite([]string{"default_access", c}, nil, tomledit.Table(defaults, c), c, level, false)
	}
	for _, name := range slices.Sorted(maps.Keys(identities)) {
		identity := tomledit.Table(identities, name)
		for _, c := range slices.Sorted(maps.Keys(connections)) {
			block, at := tomledit.Table(identity, "connections", c), []string{"identities", name, "connections", c}
			level, _ := block["level"].(string)
			switch inherited, inherits := tomledit.Table(defaults, c)["level"].(string); {
			case level == "" && inherits:
				rewrite(at, identity, block, c, inherited, true)
			case block != nil:
				rewrite(at, identity, block, c, level, false)
			}
		}
		changes = append(changes, tomledit.Change{Path: []string{"identities", name, "effects"}, Delete: true}, tomledit.Change{Path: []string{"identities", name, "routes"}, Delete: true})
		// Only routes made a device; a group of that name granted nothing.
		groups, _ := identity["groups"].([]any)
		if routes := identity["routes"] == true; routes != slices.Contains(groups, any(deviceGroup)) {
			groups = slices.DeleteFunc(slices.Clone(groups), func(g any) bool { return g == deviceGroup })
			if routes {
				groups = append(groups, deviceGroup)
			}
			changes = append(changes, tomledit.Change{Path: []string{"identities", name, "groups"}, Value: groups})
		}
	}
	changes = append(changes, tomledit.Change{Path: []string{"effects"}, Delete: true}, tomledit.Change{Path: []string{paidInference}, Delete: true})
	for _, c := range slices.Sorted(maps.Keys(connections)) {
		changes = append(changes, tomledit.Change{Path: []string{"connections", c, "effects"}, Delete: true})
	}
	policies, upgraded := tomledit.Table(source, "policies"), map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(policies)) {
		text, _ := policies[name].(string)
		switch upgraded[name] = text; {
		case text == legacyAllowKnown:
			upgraded[name] = allowKnown
		case text != allowKnown && strings.Contains(text, "input.facts.operation"):
			migration.Notices = append(migration.Notices, Notice{Path: tomledit.Path("policies", name), Hint: operationHint})
		}
	}
	// One policy that no longer compiles would refuse every unlock, and setting aside only it could drop an approval another relies on.
	_, broken := config.PreparePolicy[F](context.Background(), &config.Config{Policies: upgraded}, "")
	for _, name := range slices.Sorted(maps.Keys(upgraded)) {
		text := upgraded[name]
		if broken != nil {
			text = "package " + ownerPackage + "\n\n# " + strings.ReplaceAll(strings.TrimSuffix(text, "\n"), "\n", "\n# ") + "\n"
		}
		if text != policies[name] {
			changes = append(changes, tomledit.Change{Path: []string{"policies", name}, Value: text})
		}
	}
	if broken != nil {
		migration.Notices = append(migration.Notices, Notice{Path: tomledit.Path("policies"), Hint: "every policy is commented out, so nothing passes until they are rewritten: " + broken.Error()})
	}
	if policy, err = tomledit.Edit(policy, changes); err != nil {
		return nil, nil, err
	}
	doc["version"], _ = json.Marshal(version5)
	doc["policy"], _ = json.Marshal(policy)
	plain, err = json.Marshal(doc)
	return plain, &migration, err
}

// A version 14 rule's ask waived the level's ask, never an effects table's, so it waives each effect those tables allowed.
func ruleChanges(source map[string]any) []tomledit.Change {
	var changes []tomledit.Change
	for _, identity := range slices.Sorted(maps.Keys(tomledit.Table(source, "identities"))) {
		rules := tomledit.Table(source, "identities", identity, "rules")
		for _, id := range slices.Sorted(maps.Keys(rules)) {
			rule := tomledit.Table(rules, id)
			if version, _ := rule["version"].(int64); version != legacyFacts {
				continue
			}
			connection, _ := rule["connection"].(string)
			requirements := []config.Requirement{}
			add := func(r config.Requirement) {
				if !slices.Contains(requirements, r) {
					requirements = append(requirements, r)
				}
			}
			waive := func(e string) {
				add(config.Requirement{ID: "effect." + e, Message: fmt.Sprintf("The %s effect requires approval (Ask).", e)})
			}
			listed, _ := rule["requirements"].([]any)
			for _, value := range listed {
				r, _ := value.(map[string]any)
				id, _ := r["id"].(string)
				message, _ := r["message"].(string)
				if id != "ask" {
					add(config.Requirement{ID: id, Message: message})
					// A model call's pay is now pay.metered, which a waiver of pay covered.
					if id == "effect.pay" {
						waive("pay.metered")
					}
					continue
				}
				for _, e := range slices.Sorted(maps.Keys(config.Vocabulary)) {
					if mode, _ := legacyEffect(source, tomledit.Table(source, "identities", identity), connection, e); mode == config.ModeAllow {
						waive(e)
					}
				}
			}
			at := []string{"identities", identity, "rules", id}
			changes = append(changes, tomledit.Change{Path: slices.Concat(at, []string{"requirements"}), Value: requirements},
				tomledit.Change{Path: slices.Concat(at, []string{"version"}), Value: config.FactsVersion})
		}
	}
	return changes
}

// An access block with a level replaced default_access whole; the most specific effects table that set the effect won.
// Set reports only a table more specific than the account's. A legacy table named whole effects only.
func legacyEffect(source, identity map[string]any, connection, effect string) (config.Mode, bool) {
	whole, _, _ := strings.Cut(effect, ".")
	own := tomledit.Table(identity, "connections", connection)
	scopes := []map[string]any{tomledit.Table(own, "effects")}
	if level, _ := own["level"].(string); level == "" {
		scopes = append(scopes, tomledit.Table(source, "default_access", connection, "effects"))
	}
	scopes = append(scopes, tomledit.Table(identity, "effects"), tomledit.Table(source, "connections", connection, "effects"))
	for _, scope := range scopes {
		if mode, set := scope[whole].(string); set {
			return config.Mode(mode), true
		}
	}
	return accountEffect(source, effect), false
}

// The account's effects table, or else the ask level allow made.
func accountEffect(source map[string]any, effect string) config.Mode {
	whole, _, _ := strings.Cut(effect, ".")
	if mode, set := tomledit.Table(source, "effects")[whole].(string); set {
		return config.Mode(mode)
	}
	// A model call carries generate and pay; paid inference waived its pay ask unless the account's table set pay.
	if paid, _ := source[paidInference].(bool); paid && effect == "pay.metered" {
		return config.ModeAllow
	}
	if slices.Contains(legacyAsks, whole) {
		return config.ModeAsk
	}
	return config.ModeAllow
}

func carriesModel(operations map[string][][]string) bool {
	return slices.ContainsFunc(slices.Concat(slices.Collect(maps.Values(operations))...), func(effects []string) bool {
		return slices.Contains(effects, "pay.metered")
	})
}

// The effects of each operation a connection can carry, by action: those its connector lists, or else one per catalog action.
// Where it lists none, unlisted gives what an operation under an action may carry: what the catalog resolves and what its connector adds.
func connectionOperations(presets map[string]*catalog.Preset, name string, table map[string]any) (map[string][][]string, func(action string) [][]string, error) {
	table = maps.Clone(table)
	delete(table, "effects")
	conn, err := facts.JSON[config.Connection](table)
	if err != nil {
		return nil, nil, err
	}
	spec, err := (&config.Config{Connections: map[string]config.Connection{name: conn}, Presets: presets}).Spec(name)
	if err != nil {
		return nil, nil, err
	}
	listed, err := connections.Operations(spec)
	if err != nil {
		return nil, nil, err
	}
	actions := presets[conn.Preset].Catalog
	ops := map[string][][]string{}
	for _, o := range listed {
		ops[o.Operation.Action] = append(ops[o.Operation.Action], actions.Resolve("", o.Operation.Action, o.Operation.Effects).Effects)
	}
	if listed != nil {
		return ops, nil, nil
	}
	for action := range actions.Actions {
		ops[action] = append(ops[action], actions.Resolve("", action, nil).Effects)
	}
	return ops, func(action string) [][]string {
		more := connections.UnlistedEffects(spec, action)
		if op := actions.Resolve("", action, nil); op != nil {
			more = append(more, op.Effects)
		}
		return more
	}, nil
}

// An action entry used to leave each effect's own setting in force, but now decides every effect beneath it.
// So each action whose operations an effect held back gets the mode it had, and no operation is decided more loosely than before.
func keepRestrictions(entries map[string]any, operations map[string][][]string, restrict func([]string, config.Mode) config.Mode) map[string]config.Mode {
	modes := map[string]config.Mode{}
	for action, mode := range entries {
		s, _ := mode.(string)
		modes[action] = config.Mode(s)
	}
	decider := func(action string) (string, bool) {
		lineage := catalog.Lineage(action)
		i := slices.IndexFunc(lineage, func(a string) bool { _, ok := modes[a]; return ok })
		if i < 0 {
			return "", false
		}
		return lineage[i], true
	}
	held := map[string]config.Mode{}
	for action, carried := range operations {
		if entry, ok := decider(action); ok {
			for _, effects := range carried {
				held[action] = max(held[action], restrict(effects, modes[entry]))
			}
		}
	}
	kept := map[string]config.Mode{}
	// Shallower actions go first, so a deeper one compares with whichever entry decides it after they are written.
	for _, action := range slices.SortedFunc(maps.Keys(held), func(a, b string) int {
		return cmp.Or(cmp.Compare(len(catalog.Lineage(a)), len(catalog.Lineage(b))), strings.Compare(a, b))
	}) {
		if entry, _ := decider(action); modes[entry] != held[action] {
			modes[action], kept[action] = held[action], held[action]
		}
	}
	return kept
}
