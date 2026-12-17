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
	boundPreset        = `{"title":"T","resources":{"` + boundKind + `":{"names":[["repo"]],"public":true}},"catalog":{"actions":{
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
	boundParams    = []map[string]any{nil, {"repo": "r1"}, {"repo": "r2"}}
	boundSelectors = []string{"r1", "r2", "r*"}
	boundGroupSets = [][]string{nil, {"g1"}, {"g2"}, {"g1", "g2"}}
	boundRuleIDs   = []string{"r1", "r2", "r3"}
	// The effects the web connector gives a request no operation matched.
	boundCustomEffects = []string{"execute", "send"}
	boundPrivate       = []string{"r1"}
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
	op     *facts.Operation
	params map[string]any
	kind   string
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
			in, err := facts.JSON[map[string]any](f)
			if err != nil {
				t.Fatal(err)
			}
			d, err := program.Decide(ctx, DecisionInput{Facts: in,
				Authorization: AuthorizationInput{Modes: c.EffectModes(f.Principal.Name, f.Principal.Groups, boundConnection, f.Operation, f.Kind, rules, f.Resources), Approved: approved},
				Connection:    ConnectionInput{Returns: conn.Returns(), SendsTo: conn.Sends, Private: conn.PolicyOptions.Private, Public: c.Preset(boundConnection).Public()}})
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
						Operation: q.op, Parameters: maps.Clone(q.params), Resources: facts.NameResources(preset.Resources, q.params), Label: format.Label{Audience: pick(Audiences), Trust: pick(Trusts)},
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
						{"how its resources' names are cased", func(f *boundFacts) {
							f.Resources = slices.Clone(f.Resources)
							for i := range f.Resources {
								f.Resources[i].Name = strings.ToUpper(f.Resources[i].Name)
							}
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

// As * is a selector's only wildcard, it matches another selector as a name exactly when it covers every resource the other does.
func TestSelectorsCoverWhatTheyMatch(t *testing.T) {
	preset, _ := boundSetup(t)
	c := boundConfig(t, preset, boundPolicy{})
	for _, selector := range []string{"", "r?", "r[12]", `r\*`, "r/1"} {
		if c.validateResources("", boundConnection, map[string]map[string]ResourceAccess{boundKind: {selector: {}}}) == nil {
			t.Errorf("selector %q was accepted", selector)
		}
	}
	covers := func(selector string, names ...string) bool {
		var resources []facts.Resource
		for _, name := range names {
			resources = append(resources, facts.Resource{Kind: boundKind, Name: name})
		}
		return within(resources)(boundKind, selector)
	}
	if covers("*") || covers("r1", "r1", "r2") || !covers("r*", "r1", "r2") {
		t.Error("a selector covers a request that names resources of its kind when it matches each")
	}
	selectors, names := []string{"r1", "r*", "*", "*1", "r*1"}, []string{"r", "r1", "r2", "r11", "x1"}
	for _, wide := range selectors {
		for _, narrow := range selectors {
			every := !slices.ContainsFunc(names, func(name string) bool { return covers(narrow, name) && !covers(wide, name) })
			if covers(wide, narrow) != every {
				t.Errorf("%s matches %s as a name: %v; it covers every resource %s does: %v", wide, narrow, !every, narrow, every)
			}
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
	for _, selector := range boundSelectors {
		if r.IntN(8) != 0 {
			continue
		}
		g := ResourceAccess{Level: accessLevels[r.IntN(len(accessLevels))], Actions: map[string]Mode{}}
		// A resource block cannot be off, so that draw leaves its level unset.
		if g.Level == LevelOff {
			g.Level = ""
		}
		for _, k := range boundActions {
			if r.IntN(4) == 0 {
				g.Actions[k] = boundModes[1+r.IntN(len(boundModes)-1)]
			}
		}
		if a.Resources == nil {
			a.Resources = map[string]map[string]ResourceAccess{boundKind: {}}
		}
		a.Resources[boundKind][selector] = g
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
				requests = append(requests, boundRequest{c.ResolveAction(boundConnection, n.Key), params, KindOperation})
			}
			walk(n.Children)
		}
	}
	walk(c.trees[boundConnection])
	return requests
}

// How authorization resolves each effect: its mode under the live rules and resource blocks that cover the request, an ask those rules waive counting as allow.
func grade(c *Config, name string, groups []string, q boundRequest, rules bool) map[string]int {
	covering := map[string]Rule{}
	var resources []facts.Resource
	if rules {
		covering = c.LiveRules(name, boundConnection)
		maps.DeleteFunc(covering, func(_ string, r Rule) bool { return !r.Covers(q.op, nil, q.params) })
		resources = facts.NameResources(c.Preset(boundConnection).Resources, q.params)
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
