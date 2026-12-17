package config

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/format"
	"github.com/tinfoilsh/confidential-agent-monitor/connector/catalog"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"golang.org/x/crypto/ssh"
)

const (
	boundCases         = 10000
	boundDecisionCases = 100
	boundMinAccepted   = boundCases / 10
	boundKeepOdds      = 6
	boundConnection    = "c"
	boundWriter        = "writer"
	boundStranger      = "stranger"
	boundCertified     = "certified"
	boundOwnerPolicy   = "package sentinel\n\nallow := true\n"
	boundKind          = "repository"
	boundParent        = "organization"
	boundPath          = "branch"
	boundPreset        = `{"title":"T","resources":{"` + boundParent + `":{"names":[["org"],["to"]],"recipient":true,"ignore_case":true},
		"` + boundKind + `":{"names":[["org","repo"]],"parent":"` + boundParent + `","public":true,"ignore_case":true},
		"` + boundPath + `":{"names":[["org","repo","branch*"]],"parent":"` + boundKind + `","ignore_case":true}},"catalog":{"actions":{
		"doc.read":{"title":"Read","effects":["read"]},
		"doc.write":{"title":"Write","effects":["write"]},
		"doc.write.force":{"title":"Force","effects":["write","delete"]},
		"mail.send":{"title":"Send","effects":["send"]}}}}`
)

var (
	boundModes     = []Mode{ModeOff, ModeAsk, ModeAllow}
	boundEffects   = []string{"read", "write", "delete", "send", "session", EffectUnknown}
	boundActions   = []string{"doc", "doc.read", "doc.write", "doc.write.force", "mail.send"}
	boundGroups    = []string{"g1", "g2"}
	boundNames     = []string{boundWriter, "x", "y", boundCertified}
	boundParams    = []map[string]any{nil, {"org": "a"}, {"org": "a", "repo": "r1"}, {"org": "a", "repo": "r2", "to": "b"}, {"org": "a", "repo": "r1", "branch": "main"}}
	boundSelectors = [][2]string{{boundParent, "a"}, {boundParent, "*"}, {boundKind, "a/r1"}, {boundKind, "a/r*"}, {boundKind, "*/*"}}
	boundGroupSets = [][]string{nil, {"g1"}, {"g2"}, {"g1", "g2"}}
	boundRuleIDs   = []string{"r1", "r2", "r3"}
	// The effects the web connector gives a request no operation matched.
	boundCustomEffects = []string{"execute", "send"}
	boundPrivate       = []string{"a/r*"}
)

type boundPolicy struct {
	identities map[string]Identity
	groups     map[string]Group
}

// The facts authorization gives the policy, as cmd/perimeter's requestFacts encodes them.
type boundFacts struct {
	Version    int              `json:"version"`
	Kind       string           `json:"kind"`
	Principal  facts.Principal  `json:"principal"`
	Service    string           `json:"service"`
	Connection string           `json:"connection"`
	Operation  *facts.Operation `json:"operation"`
	Parameters map[string]any   `json:"parameters"`
	Resources  []facts.Resource `json:"resources,omitempty"`
	Label      format.Label     `json:"label"`
	Flow       boundFlow        `json:"flow"`
	Title      string           `json:"title"`
	Details    any              `json:"details"`
}

type boundFlow struct {
	SendsTo string       `json:"sends_to"`
	Returns format.Label `json:"returns"`
}

type boundRequest struct {
	op        *facts.Operation
	params    map[string]any
	kind      string
	resources []facts.Resource
}

// Whatever policy write Reframes and Exceeds accept, no principal resolves any request higher than before or than the writer's standing access does.
func TestExceedsBoundsAccess(t *testing.T) {
	preset, keys := boundSetup(t)
	accepted := 0
	for seed := range uint64(boundCases) {
		r := rand.New(rand.NewPCG(seed, seed))
		drawn := drawPolicy(r, keys, nil)
		before, after := boundConfig(t, preset, drawn), boundConfig(t, preset, drawPolicy(r, keys, &drawn))
		writer := before.Identities[boundWriter].Groups
		if Reframes(before, after) || Exceeds(before, after, facts.Principal{Name: boundWriter, Groups: writer}) != nil {
			continue
		}
		accepted++
		principals := [][3]any{}
		for _, name := range boundNames {
			// A removed identity's key no longer signs in, though a certificate still does.
			if _, kept := after.Identities[name]; kept {
				principals = append(principals, [3]any{name, before.Identities[name].Groups, after.Identities[name].Groups})
			}
		}
		// A certificate adds the groups it names to those its identity declares.
		for _, groups := range boundGroupSets {
			union := func(declared []string) []string {
				return slices.Compact(slices.Sorted(slices.Values(slices.Concat(declared, groups))))
			}
			principals = append(principals, [3]any{boundCertified, union(before.Identities[boundCertified].Groups), union(after.Identities[boundCertified].Groups)})
		}
		for _, groups := range boundGroupSets {
			principals = append(principals, [3]any{boundStranger, groups, groups})
		}
		for _, q := range boundRequests(after) {
			own := grade(before, boundWriter, writer, q, false)
			for _, p := range principals {
				name, was, now := p[0].(string), p[1].([]string), p[2].([]string)
				had := grade(before, name, was, q, true)
				for effect, got := range grade(after, name, now, q, true) {
					if got > max(had[effect], own[effect]) {
						t.Fatalf("seed %d: %s in %v gets %s at %d on %+v with %v (%s); it had %d and the writer holds %d",
							seed, name, now, effect, got, q.op, q.params, q.kind, had[effect], own[effect])
					}
				}
			}
		}
	}
	if accepted < boundMinAccepted {
		t.Fatalf("only %d of %d writes were accepted, too few to check", accepted, boundCases)
	}
}

// A request withholding which operation it is or its parameters, or from an agent that has seen more, gets no more for it.
func TestDecisionsMonotoneInFacts(t *testing.T) {
	preset, keys := boundSetup(t)
	ctx := context.Background()
	program, err := PreparePolicy[boundFacts](ctx, &Config{Lattices: Lattices{Confidentiality: true, Integrity: true}, Policies: map[string]string{"owner": boundOwnerPolicy}}, "")
	if err != nil {
		t.Fatal(err)
	}
	outcomes := map[Outcome]int{OutcomeDeny: 0, OutcomeAsk: 1, OutcomeAllow: 2}
	more := func(got, want Decision) bool {
		if got.Outcome != OutcomeAllow || want.Outcome != OutcomeAllow {
			return outcomes[got.Outcome] > outcomes[want.Outcome]
		}
		return slices.Index(Audiences, got.Next.Audience) > slices.Index(Audiences, want.Next.Audience) || slices.Index(Trusts, got.Next.Trust) > slices.Index(Trusts, want.Next.Trust)
	}
	for seed := range uint64(boundDecisionCases) {
		r := rand.New(rand.NewPCG(seed, seed))
		pick := func(levels []string) string { return levels[r.IntN(len(levels))] }
		drawn := drawPolicy(r, keys, nil)
		// Entries may also name what a request no operation matched becomes.
		var blocks []Access
		for _, name := range slices.Sorted(maps.Keys(drawn.identities)) {
			blocks = append(blocks, drawn.identities[name].Connections[boundConnection])
		}
		for _, name := range slices.Sorted(maps.Keys(drawn.groups)) {
			blocks = append(blocks, drawn.groups[name].Connections[boundConnection])
		}
		for _, a := range blocks {
			if a.Actions != nil && r.IntN(2) == 0 {
				a.Actions[facts.CustomAction] = boundModes[r.IntN(len(boundModes))]
				for _, e := range boundCustomEffects {
					a.Effects[e] = boundModes[r.IntN(len(boundModes))]
				}
			}
		}
		c := boundConfig(t, preset, drawn)
		conn := c.Connections[boundConnection]
		conn.Contents, conn.Sends, conn.Strangers = pick(Audiences), pick(Audiences), r.IntN(2) == 0
		if r.IntN(2) == 0 {
			conn.PolicyOptions.Private = boundPrivate
		}
		c.Connections[boundConnection] = conn
		// As authorization decides: the rules covering the request answer their gaps.
		decide := func(f boundFacts) Decision {
			rules, approved := c.LiveRules(f.Principal.Name, boundConnection), []string{}
			maps.DeleteFunc(rules, func(_ string, r Rule) bool { return !r.Covers(f.Operation, nil, f.Parameters) })
			for _, rule := range rules {
				for _, q := range rule.Requirements {
					approved = append(approved, q.ID)
				}
			}
			f.Resources = c.MarkPrivate(boundConnection, f.Resources)
			in, err := facts.JSON[map[string]any](f)
			if err != nil {
				t.Fatal(err)
			}
			d, err := program.Decide(ctx, DecisionInput{Facts: in,
				Authorization: AuthorizationInput{Modes: c.EffectModes(f.Principal.Name, f.Principal.Groups, boundConnection, f.Operation, f.Kind, rules, f.Resources), Approved: approved},
				Connection:    ConnectionInput{Returns: conn.Returns(), SendsTo: conn.Sends, Public: c.Preset(boundConnection).Public(), Recipients: c.Preset(boundConnection).Recipients()}})
			if err != nil {
				t.Fatal(err)
			}
			return d
		}
		principals := map[string][][]string{boundStranger: boundGroupSets}
		for name, id := range c.Identities {
			principals[name] = [][]string{id.Groups}
		}
		for _, name := range slices.Sorted(maps.Keys(principals)) {
			for _, groups := range principals[name] {
				for _, q := range boundRequests(c) {
					if q.op == nil || len(q.op.Effects) == 0 {
						continue
					}
					full := boundFacts{Version: FactsVersion, Kind: q.kind, Principal: facts.Principal{Name: name, Groups: groups}, Service: conn.Preset, Connection: boundConnection,
						Operation: q.op, Parameters: maps.Clone(q.params), Resources: q.resources, Label: format.Label{Audience: pick(Audiences), Trust: pick(Trusts)},
						Flow: boundFlow{SendsTo: pick(append([]string{"", SendsToConnection}, Audiences...)), Returns: format.Label{Audience: pick(append([]string{""}, Audiences...)), Trust: pick(append([]string{""}, Trusts...))}}}
					if full.Parameters == nil {
						full.Parameters = map[string]any{}
					}
					want, seen := decide(full), Meet(full.Label, format.Label{Audience: pick(Audiences), Trust: pick(Trusts)})
					withheld := []struct {
						what   string
						change func(*boundFacts)
					}{
						{"its operation", func(f *boundFacts) { f.Operation = nil }},
						{"its operation, as a custom request", func(f *boundFacts) {
							f.Operation = &facts.Operation{Action: facts.CustomAction, Effects: boundCustomEffects}
						}},
						{"its parameters", func(f *boundFacts) { f.Parameters = map[string]any{} }},
						{"its resources", func(f *boundFacts) { f.Resources = nil }},
						{"the name of one of its resources", func(f *boundFacts) {
							if len(q.params) != 0 {
								blanked := maps.Clone(q.params)
								blanked[slices.Sorted(maps.Keys(q.params))[r.IntN(len(q.params))]] = ""
								f.Resources = boundResources(preset, blanked)
							}
						}},
						{"how its parameters are cased", func(f *boundFacts) {
							cased := map[string]any{}
							for name, value := range q.params {
								cased[name] = strings.ToUpper(value.(string))
							}
							f.Resources = boundResources(preset, cased)
						}},
						{"what the agent has seen", func(f *boundFacts) { f.Label = format.Label{Audience: seen.Audience, Trust: seen.Trust} }},
					}
					for _, w := range withheld {
						f := full
						w.change(&f)
						if got := decide(f); more(got, want) {
							t.Fatalf("seed %d: %s in %v withholding %s on %s gets %s where it got %s", seed, name, groups, w.what, q.op.Action, got.Outcome, want.Outcome)
						}
					}
				}
			}
		}
	}
}

// As * is a selector's only wildcard, it matches another selector as a name exactly when it covers every resource the other does,
// and then the other decides a request naming such a resource unless the two are equivalent.
func TestSelectorsCoverWhatTheyMatch(t *testing.T) {
	preset, keys := boundSetup(t)
	c := boundConfig(t, preset, boundPolicy{})
	accepts := func(kind, selector string) bool {
		return c.validateResources("", boundConnection, map[string]map[string]ResourceAccess{kind: {selector: {}}}) == nil
	}
	for kind, selectors := range map[string][]string{boundKind: {"", "a", "a/", "a/r/1", "*/r1", "a*/r1"}, boundPath: {"a/r", "a/r/", "*/r/main"}, boundParent: {"a*"}} {
		for _, selector := range selectors {
			if accepts(kind, selector) {
				t.Errorf("%s selector %q was accepted", kind, selector)
			}
		}
	}
	for kind, examples := range map[string][2][]string{
		boundKind: {{"a/r1", "A/R1", "a/r*", "a/*r*", "a/*", "*/*", "a/*1", "a/r*1", "a/r?", "a/r[1]"}, {"a/r", "a/r1", "a/r2", "a/r11", "a/x1", "a/xr", "b/r1"}},
		boundPath: {{"a/r/main", "a/r/*", "a/r/x/*", "a/r/*/y", "a/r/x*", "a/*/*", "*/*/*"}, {"a/r/main", "a/r/x", "a/r/xy", "a/r/x/y", "a/r/x/y/z", "a/r/x/z/y", "a/s/x", "b/r/main"}},
	} {
		k, selectors := preset.Resources[kind], examples[0]
		for _, wide := range selectors {
			if !accepts(kind, wide) {
				t.Errorf("%s selector %q was refused", kind, wide)
			}
			for _, narrow := range selectors {
				every := !slices.ContainsFunc(slices.Concat(selectors, examples[1]), func(name string) bool { return k.Matches(narrow, name) && !k.Matches(wide, name) })
				if k.Matches(wide, narrow) != every {
					t.Errorf("%s matches %s as a name: %v; it covers every resource %s does: %v", wide, narrow, !every, narrow, every)
				}
				if every && !k.Matches(narrow, wide) {
					cfg := boundConfig(t, preset, boundPolicy{identities: map[string]Identity{"x": {Key: keys["x"], Connections: map[string]Access{boundConnection: {Resources: map[string]map[string]ResourceAccess{kind: {wide: {Level: LevelAllow}, narrow: {Level: LevelAsk}}}}}}}})
					if got := cfg.EffectModes("x", nil, boundConnection, cfg.ResolveAction(boundConnection, "doc.write"), KindOperation, nil, []facts.Resource{{Kind: kind, Name: narrow}})["write"].Mode; got != ModeAsk {
						t.Errorf("%s set to ask under %s set to allow leaves write at %s", narrow, wide, got)
					}
				}
			}
		}
	}
}

// Each effect gets the least any resource the request names gets from the most specific grant covering it, never less than the holder's own access,
// and any grant opens a session.
func TestResourceGrantsDecide(t *testing.T) {
	preset, keys := boundSetup(t)
	repo := func(name string) facts.Resource { return facts.Resource{Kind: boundKind, Name: name} }
	org := func(name string) facts.Resource { return facts.Resource{Kind: boundParent, Name: name} }
	for _, c := range []struct {
		what      string
		own       Level
		grants    map[string]map[string]ResourceAccess
		global    map[string]map[string]ResourceAccess
		resources []facts.Resource
		want      Mode
	}{
		{"a peer no grant covers", LevelRead, map[string]map[string]ResourceAccess{boundKind: {"a/r1": {Level: LevelAllow}}}, nil, []facts.Resource{repo("a/r1"), org("b")}, ModeOff},
		{"peers both granted", LevelRead, map[string]map[string]ResourceAccess{boundKind: {"a/r1": {Level: LevelAllow}}, boundParent: {"b": {Level: LevelAsk}}}, nil, []facts.Resource{repo("a/r1"), org("b")}, ModeAsk},
		{"a grant on what holds the resource", LevelRead, map[string]map[string]ResourceAccess{boundParent: {"a": {Level: LevelAllow}}}, nil, []facts.Resource{repo("a/r1")}, ModeAllow},
		{"a narrower selector set lower", LevelRead, map[string]map[string]ResourceAccess{boundKind: {"a/*": {Level: LevelAllow}, "a/r1": {Level: LevelAsk}}}, nil, []facts.Resource{repo("a/r1")}, ModeAsk},
		{"a longer pattern set lower", LevelRead, map[string]map[string]ResourceAccess{boundKind: {"a/r*": {Level: LevelAllow}, "a/r1*": {Level: LevelAsk}}}, nil, []facts.Resource{repo("a/r1")}, ModeAsk},
		{"off on the resource's own kind", LevelRead, map[string]map[string]ResourceAccess{boundParent: {"a": {Level: LevelAllow}}, boundKind: {"a/r1": {Level: LevelOff}}}, nil, []facts.Resource{repo("a/r1")}, ModeOff},
		{"the identity's selector set lower than the global group's", LevelRead, map[string]map[string]ResourceAccess{boundKind: {"a/r1": {Level: LevelAsk}}}, map[string]map[string]ResourceAccess{boundKind: {"a/r1": {Level: LevelAllow}}}, []facts.Resource{repo("a/r1")}, ModeAsk},
		{"an unnamed resource", LevelRead, map[string]map[string]ResourceAccess{boundKind: {"*/*": {Level: LevelAllow}}, boundParent: {"*": {Level: LevelAllow}}}, nil, []facts.Resource{repo("a/r1"), org("")}, ModeOff},
		{"a grant below the holder's access", LevelAllow, map[string]map[string]ResourceAccess{boundKind: {"a/r1": {Level: LevelRead}}}, nil, []facts.Resource{repo("a/r1")}, ModeAllow},
		{"a holder with only a grant", "", map[string]map[string]ResourceAccess{boundKind: {"a/r1": {Level: LevelAllow}}}, nil, []facts.Resource{repo("a/r1")}, ModeAllow},
	} {
		cfg := boundConfig(t, preset, boundPolicy{identities: map[string]Identity{"x": {Key: keys["x"], Connections: map[string]Access{boundConnection: {Level: c.own, Resources: c.grants}}}},
			groups: map[string]Group{GlobalGroup: {Connections: map[string]Access{boundConnection: {Resources: c.global}}}}})
		if got := cfg.EffectModes("x", nil, boundConnection, cfg.ResolveAction(boundConnection, "doc.write"), KindOperation, nil, c.resources)["write"].Mode; got != c.want {
			t.Errorf("%s: write is %s, want %s", c.what, got, c.want)
		}
		if !cfg.Reaches("x", nil, boundConnection) || cfg.EffectModes("x", nil, boundConnection, nil, KindAdmission, nil, nil)["session"].Mode == ModeOff {
			t.Errorf("%s: the holder cannot open a session", c.what)
		}
	}
}

// Data stored in or delivered to a resource reaches anyone unless a private glob matches its nearest holder that can be public or receive.
func TestPrivateGlobsDecideWhoDataReaches(t *testing.T) {
	preset, _ := boundSetup(t)
	c := boundConfig(t, preset, boundPolicy{})
	conn := c.Connections[boundConnection]
	conn.PolicyOptions.Private = []string{"a/r?"}
	c.Connections[boundConnection] = conn
	program, err := PreparePolicy[boundFacts](t.Context(), &Config{Policies: map[string]string{"owner": boundOwnerPolicy}}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []struct {
		action string
		params map[string]any
		want   string
	}{
		{"doc.write", map[string]any{"org": "a", "repo": "r1", "branch": "main"}, AudienceMe},
		{"doc.write", map[string]any{"org": "b", "repo": "x"}, AudienceAnyone},
		{"mail.send", map[string]any{"org": "a", "repo": "r1", "to": "b"}, AudienceAnyone},
	} {
		in, err := facts.JSON[map[string]any](boundFacts{Version: FactsVersion, Kind: KindOperation, Connection: boundConnection, Operation: c.ResolveAction(boundConnection, q.action),
			Parameters: q.params, Resources: c.MarkPrivate(boundConnection, boundResources(preset, q.params))})
		if err != nil {
			t.Fatal(err)
		}
		d, err := program.Decide(t.Context(), DecisionInput{Facts: in, Authorization: AuthorizationInput{Modes: map[string]Setting{}}, Connection: ConnectionInput{SendsTo: conn.Sends, Public: preset.Public(), Recipients: preset.Recipients()}})
		if err != nil || d.SendsTo != q.want {
			t.Errorf("%s on %v reaches %s (%v), want %s", q.action, q.params, d.SendsTo, err, q.want)
		}
	}
}

func boundSetup(t *testing.T) (*catalog.Preset, map[string]string) {
	t.Helper()
	preset, err := catalog.Decode([]byte(boundPreset))
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{}
	for i, name := range boundNames {
		if name == boundCertified {
			continue
		}
		key, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 1)}, ed25519.SeedSize)).Public())
		if err != nil {
			t.Fatal(err)
		}
		keys[name] = string(ssh.MarshalAuthorizedKey(key))
	}
	return preset, keys
}

// Without a base every part is drawn; with one each part is kept from it but one time in boundKeepOdds.
func drawPolicy(r *rand.Rand, keys map[string]string, base *boundPolicy) boundPolicy {
	keep := func() bool { return base != nil && r.IntN(boundKeepOdds) != 0 }
	p := boundPolicy{map[string]Identity{}, map[string]Group{}}
	for _, name := range boundNames {
		if base != nil && name != boundWriter && !keep() {
			continue
		}
		id := Identity{Key: keys[name], Certificate: keys[name] == "", Connections: map[string]Access{}, Rules: map[string]Rule{}}
		if keep() {
			id.Groups = base.identities[name].Groups
		} else {
			id.Groups = slices.DeleteFunc(slices.Clone(boundGroups), func(string) bool { return r.IntN(2) == 0 })
		}
		if keep() {
			maps.Copy(id.Connections, base.identities[name].Connections)
		} else if a, ok := drawAccess(r); ok {
			id.Connections[boundConnection] = a
		}
		if keep() {
			maps.Copy(id.Rules, base.identities[name].Rules)
		}
		for range r.IntN(len(boundRuleIDs)) {
			if !keep() {
				id.Rules[boundRuleIDs[r.IntN(len(boundRuleIDs))]] = drawRule(r)
			}
		}
		p.identities[name] = id
	}
	for _, g := range append([]string{GlobalGroup}, boundGroups...) {
		if keep() {
			if old, ok := base.groups[g]; ok {
				p.groups[g] = old
			}
		} else if a, ok := drawAccess(r); ok {
			p.groups[g] = Group{Connections: map[string]Access{boundConnection: a}}
		}
	}
	return p
}

func drawAccess(r *rand.Rand) (Access, bool) {
	if r.IntN(3) == 0 {
		return Access{}, false
	}
	a := Access{Effects: map[string]Mode{}, Actions: map[string]Mode{}}
	if r.IntN(2) == 0 {
		a.Level = accessLevels[r.IntN(len(accessLevels))]
	}
	for _, e := range boundEffects {
		if r.IntN(4) == 0 {
			a.Effects[e] = boundModes[r.IntN(len(boundModes))]
		}
	}
	for _, k := range boundActions {
		if r.IntN(4) == 0 {
			a.Actions[k] = boundModes[r.IntN(len(boundModes))]
		}
	}
	for _, s := range boundSelectors {
		if r.IntN(8) != 0 {
			continue
		}
		g := ResourceAccess{Actions: map[string]Mode{}}
		if r.IntN(2) == 0 {
			g.Level = accessLevels[r.IntN(len(accessLevels))]
		}
		for _, k := range boundActions {
			if r.IntN(4) == 0 {
				g.Actions[k] = boundModes[r.IntN(len(boundModes))]
			}
		}
		if a.Resources == nil {
			a.Resources = map[string]map[string]ResourceAccess{}
		}
		if a.Resources[s[0]] == nil {
			a.Resources[s[0]] = map[string]ResourceAccess{}
		}
		a.Resources[s[0]][s[1]] = g
	}
	return a, true
}

func drawRule(r *rand.Rand) Rule {
	rule := Rule{Version: FactsVersion, Requirements: []Requirement{}, Allow: r.IntN(2) == 0,
		Cover: Cover{Connection: boundConnection, Action: boundActions[r.IntN(len(boundActions))], Parameters: boundParams[r.IntN(len(boundParams))]}}
	if !rule.Allow {
		rule.Requirements = []Requirement{{ID: gapEffect + boundEffects[r.IntN(len(boundEffects))]}}
	}
	if r.IntN(4) == 0 {
		rule.Uses = 1
	}
	switch r.IntN(4) {
	case 0:
		rule.Expires = time.Now().Add(time.Hour)
	case 1:
		rule.Expires = time.Now().Add(-time.Hour)
	}
	if r.IntN(8) == 0 {
		rule.Enabled = new(bool)
	}
	return rule
}

func boundConfig(t *testing.T, preset *catalog.Preset, p boundPolicy) *Config {
	t.Helper()
	c := &Config{Identities: p.identities, Groups: p.groups, Presets: map[string]*catalog.Preset{"t": preset},
		Connections: map[string]Connection{boundConnection: {Preset: "t", Contents: AudienceMe, Sends: AudienceMe,
			Setup: map[string]json.RawMessage{"web": json.RawMessage(`{"url":"https://example.com"}`)}}}}
	if err := c.validate(func(ConnectionSpec) (map[string]facts.Observation, error) { return nil, nil }); err != nil {
		t.Fatal(err)
	}
	return c
}

// Every action of the connection with each parameter set, an unrecognized request and an admission.
func boundRequests(c *Config) []boundRequest {
	requests := []boundRequest{{kind: KindAdmission}, {kind: KindOperation}}
	var walk func([]ActionNode)
	walk = func(nodes []ActionNode) {
		for _, n := range nodes {
			for _, params := range boundParams {
				requests = append(requests, boundRequest{c.ResolveAction(boundConnection, n.Key), params, KindOperation, boundResources(c.Preset(boundConnection), params)})
			}
			walk(n.Children)
		}
	}
	walk(c.trees[boundConnection])
	return requests
}

// The resources a request names whose operation selects just the parameters it carries.
func boundResources(preset *catalog.Preset, params map[string]any) []facts.Resource {
	scope := map[string]facts.Selector{}
	for name := range params {
		scope[name] = facts.Selector{}
	}
	return facts.NameResources(preset.Resources, scope, params)
}

// How authorization resolves each effect: its mode under the live rules and resource blocks that cover the request, an ask those rules waive counting as allow.
func grade(c *Config, name string, groups []string, q boundRequest, rules bool) map[string]int {
	covering := map[string]Rule{}
	var resources []facts.Resource
	if rules {
		covering = c.LiveRules(name, boundConnection)
		maps.DeleteFunc(covering, func(_ string, r Rule) bool { return !r.Covers(q.op, nil, q.params) })
		resources = q.resources
	}
	modes := c.EffectModes(name, groups, boundConnection, q.op, q.kind, covering, resources)
	if q.kind == KindAdmission && !rules {
		modes = c.tiersFor(name, groups, boundConnection, nil).modes(nil, []string{"session"})
	}
	grades := map[string]int{}
	for effect, s := range modes {
		grades[effect] = modeRank[s.Mode]
		for _, r := range covering {
			if s.Mode == ModeAsk && slices.ContainsFunc(r.Requirements, func(q Requirement) bool { return q.ID == gapEffect+effect }) {
				grades[effect] = modeRank[ModeAllow]
			}
		}
	}
	return grades
}
