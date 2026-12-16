package config

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"maps"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/connector/catalog"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"golang.org/x/crypto/ssh"
)

const (
	boundCases       = 10000
	boundMinAccepted = boundCases / 10
	boundKeepOdds    = 6
	boundConnection  = "c"
	boundWriter      = "writer"
	boundStranger    = "stranger"
	boundCertified   = "certified"
	boundPreset      = `{"title":"T","catalog":{"actions":{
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
	boundGroupSets = [][]string{nil, {"g1"}, {"g2"}, {"g1", "g2"}}
	boundRuleIDs   = []string{"r1", "r2", "r3"}
	// The effects the web connector gives a request no operation matched.
	boundCustomEffects = []string{"execute", "send"}
)

type boundPolicy struct {
	identities map[string]Identity
	groups     map[string]Group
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

// A request no reviewed operation matched could be any of them, so it gets no more than the most restricted one that did.
func TestUnmatchedRequestsGetNoMore(t *testing.T) {
	preset, keys := boundSetup(t)
	unmatched := []*facts.Operation{nil, {Action: facts.CustomAction, Effects: boundCustomEffects}}
	for seed := range uint64(boundCases) {
		r := rand.New(rand.NewPCG(seed, seed))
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
		principals := map[string][][]string{boundStranger: boundGroupSets}
		for name, id := range c.Identities {
			principals[name] = [][]string{id.Groups}
		}
		for name, mixes := range principals {
			for _, groups := range mixes {
				least := modeRank[ModeAllow]
				for _, q := range boundRequests(c) {
					if q.op != nil && len(q.op.Effects) != 0 {
						least = min(least, modeRank[strictest(c.EffectModes(name, groups, boundConnection, q.op, KindOperation, nil)).Mode])
					}
				}
				for _, op := range unmatched {
					if got := strictest(c.EffectModes(name, groups, boundConnection, op, KindOperation, nil)); modeRank[got.Mode] > least {
						t.Fatalf("seed %d: %s in %v gets %s on %+v, more than on every recognized operation", seed, name, groups, got.Mode, op)
					}
				}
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

// How authorization resolves each effect: its mode under the live rules that cover the request, an ask those rules waive counting as allow.
func grade(c *Config, name string, groups []string, q boundRequest, rules bool) map[string]int {
	covering := map[string]Rule{}
	if rules {
		covering = c.LiveRules(name, boundConnection)
		maps.DeleteFunc(covering, func(_ string, r Rule) bool { return !r.Covers(q.op, nil, q.params) })
	}
	modes := c.EffectModes(name, groups, boundConnection, q.op, q.kind, covering)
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
