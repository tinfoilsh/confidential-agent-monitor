package config

import (
	"cmp"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/format"
	"github.com/tinfoilsh/confidential-agent-monitor/connector/catalog"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"github.com/tinfoilsh/confidential-agent-monitor/core/tomledit"
	"golang.org/x/crypto/ssh"
)

const (
	AgentConnection    = "agent"
	OwnerName          = "owner"
	maxPolicyBytes     = 2 << 20
	maxProposalChanges = 256
)

type ConnectionSpec struct {
	Name, Protocol              string
	Config, Definition, Options json.RawMessage
	MatchOnly                   bool
}

type Access struct {
	Level   Level           `json:"level,omitempty"`
	Actions map[string]Mode `json:"actions,omitempty"`
	Effects map[string]Mode `json:"effects,omitempty"`
	// Access to the resources of a kind that a selector covers, by kind, then selector, such as repository, then acme/api-*.
	ByResource map[string]map[string]Access `json:"resources,omitempty"`
}

type Group struct {
	Connections map[string]Access `json:"connections,omitempty"`
}

type Requirement struct {
	ID      string `json:"id"`
	Message string `json:"message"`
}

type Cover struct {
	Connection string         `json:"connection,omitempty"`
	Action     string         `json:"action,omitempty"`
	Operation  string         `json:"operation,omitempty"`
	Parameters map[string]any `json:"parameters,omitempty"`
	// How many requests it applies to; zero is any number.
	Uses int `json:"uses,omitempty"`
}

type Rule struct {
	Enabled *bool `json:"enabled,omitempty"`
	Version int   `json:"version"`
	Cover
	Definition   string         `json:"definition,omitempty"`
	Scope        map[string]any `json:"scope,omitzero"`
	Requirements []Requirement  `json:"requirements"`
	// Allows what the rule covers, whatever the identity's access says.
	Allow   bool      `json:"allow,omitempty"`
	Expires time.Time `json:"expires,omitzero"`
	Reason  string    `json:"reason,omitempty"`
	// What the rule covers besides any action it names itself, each counting uses of its own.
	Grants []Cover `json:"grants,omitzero"`
}

func (r Rule) Expired() bool { return !r.Expires.IsZero() && !time.Now().Before(r.Expires) }

// A rule's own action is its first grant, and a grant that names no connection is for the rule's.
func (r Rule) Fold() Rule {
	grants := []Cover{}
	if r.Action != "" {
		grants = append(grants, r.Cover)
	}
	r.Grants = append(grants, r.Grants...)
	for i := range r.Grants {
		r.Grants[i].Connection = cmp.Or(r.Grants[i].Connection, r.Connection)
	}
	r.Cover = Cover{}
	return r
}

type Identity struct {
	Key         string                     `json:"key,omitempty"`
	Certificate bool                       `json:"certificate,omitempty"`
	Groups      []string                   `json:"groups,omitempty"`
	Connections map[string]Access          `json:"connections"`
	Rules       map[string]Rule            `json:"rules,omitempty"`
	Attributes  map[string]json.RawMessage `json:",embed"`
}

type PolicyOptions struct {
	Private []string `json:"private,omitempty"`
	Address string   `json:"address,omitempty"`
	Origin  string   `json:"origin,omitempty"`
}

type Connection struct {
	Preset        string                     `json:"preset"`
	MatchOnly     bool                       `json:"match_only,omitempty"`
	PolicyOptions PolicyOptions              `json:"policy_options"`
	Contents      string                     `json:"contents"`
	Strangers     bool                       `json:"strangers"`
	Sends         string                     `json:"sends"`
	Setup         map[string]json.RawMessage `json:",embed"`
}

// What reading from a connection returns to an agent, unless its connector says otherwise.
func (c Connection) Returns() format.Label {
	trust := TrustTrusted
	if c.Strangers {
		trust = TrustUntrusted
	}
	return format.Label{Audience: c.Contents, Trust: trust}
}

type Lattices struct {
	Confidentiality bool `json:"confidentiality"`
	Integrity       bool `json:"integrity"`
}

type Config struct {
	Groups            map[string]Group      `json:"groups,omitempty"`
	Lattices          Lattices              `json:"lattices"`
	AllowNetworks     []netip.Prefix        `json:"allow_networks"`
	Connections       map[string]Connection `json:"connections"`
	Identities        map[string]Identity   `json:"identities"`
	Policies          map[string]string     `json:"policies"`
	Data              map[string]any        `json:"data"`
	Catalogs          map[string]string     `json:"catalogs,omitempty"`
	NameByFingerprint map[string]string     `json:"-"`

	Presets    map[string]*catalog.Preset `json:"-"`
	operations map[string]map[string]facts.Observation
	specs      map[string]ConnectionSpec
	trees      map[string][]ActionNode
}

type PresetLoader func(*Config) (map[string]*catalog.Preset, error)

// An OperationLister lists the operations a connection's requests can carry, where its connector knows them ahead of time.
type OperationLister func(ConnectionSpec) (map[string]facts.Observation, error)

func validateModes(where string, modes map[string]Mode, effects bool) error {
	for key, mode := range modes {
		if _, ok := Vocabulary[key]; effects && !ok {
			return fmt.Errorf("%s: unknown effect %q", where, key)
		}
		if !mode.valid() {
			return fmt.Errorf("%s.%s must be off, ask or allow", where, tomledit.Key(key))
		}
	}
	return nil
}

func validateBlock(at string, a Access) error {
	if a.Level != "" && !slices.Contains(accessLevels, a.Level) {
		return fmt.Errorf("%s.level must be one of %v", at, accessLevels)
	}
	if err := validateModes(at+".effects", a.Effects, true); err != nil {
		return err
	}
	return validateModes(at+".actions", a.Actions, false)
}

func (c *Config) validateAccess(where string, connections map[string]Access) error {
	for connection, a := range connections {
		at := tomlPath(where, connection)
		if _, ok := c.Connection(connection); !ok {
			return fmt.Errorf("%s: connection %s does not exist", at, connection)
		}
		// A level there would grant every action of the Perimeter's API, root included.
		if connection == PerimeterConnection && (a.Level != "" || a.Effects != nil || a.ByResource != nil) {
			return fmt.Errorf("%s: the %s connection is granted by actions only", at, PerimeterConnection)
		}
		if err := validateBlock(at, a); err != nil {
			return err
		}
		if err := c.validateResources(at, connection, a.ByResource); err != nil {
			return err
		}
	}
	return nil
}

func (c *Config) kinds(connection string) facts.Kinds {
	if p := c.Preset(connection); p != nil {
		return p.Kinds
	}
	return nil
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

func Load(text string, presets PresetLoader, operations OperationLister) (*Config, error) {
	if len(text) > maxPolicyBytes {
		return nil, errors.New("policy source is too large")
	}
	decoded, err := tomledit.Read(text)
	if err != nil {
		return nil, err
	}
	cfg := &Config{Lattices: Lattices{Confidentiality: true}}
	raw, err := json.Marshal(decoded)
	if err == nil {
		err = facts.DecodeNumbers(raw, cfg)
	}
	if err == nil {
		cfg.Presets, err = presets(cfg)
	}
	if err == nil {
		err = cfg.validate(operations)
	}
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) validate(operations OperationLister) error {
	if _, listed := c.Presets[PerimeterConnection]; listed {
		return fmt.Errorf("preset %s is the Perimeter's own; a catalog cannot list one of that name", PerimeterConnection)
	}
	c.operations = map[string]map[string]facts.Observation{}
	c.specs = map[string]ConnectionSpec{}
	for name, conn := range c.Connections {
		if name == AgentConnection || name == PerimeterConnection {
			return fmt.Errorf("connection name %s is reserved", name)
		}
		if conn.Preset == "" {
			return fmt.Errorf("connection %s needs a preset", name)
		}
		if !slices.Contains(Audiences, conn.Contents) || !slices.Contains(Audiences, conn.Sends) {
			return fmt.Errorf("connection %s: contents and sends must be one of %v", name, Audiences)
		}
		spec, err := c.Spec(name)
		if err != nil {
			return err
		}
		c.specs[name] = spec
		if c.operations[name], err = operations(spec); err != nil {
			return fmt.Errorf("connection %s: %w", name, err)
		}
		for id, o := range c.operations[name] {
			if o.Operation.Effects != nil && !ValidEffects(o.Operation.Effects) {
				return fmt.Errorf("connection %s: invalid effects for operation %s", name, id)
			}
		}
		for _, pattern := range conn.PolicyOptions.Private {
			if _, err := facts.Glob(pattern, '/'); err != nil {
				return fmt.Errorf("connection %s: %w", name, err)
			}
		}
	}
	c.trees = map[string][]ActionNode{}
	for _, name := range c.connectionNames() {
		c.trees[name] = c.actionTree(name)
	}
	for name, group := range c.Groups {
		if err := c.validateAccess(tomlPath("groups", name, "connections"), group.Connections); err != nil {
			return err
		}
	}
	c.NameByFingerprint = map[string]string{}
	for name, id := range c.Identities {
		if name == "" {
			return errors.New("an identity needs a name")
		}
		if name == OwnerName {
			return fmt.Errorf("identity name %s is reserved for the owner", name)
		}
		if (id.Key != "") == id.Certificate {
			return fmt.Errorf("identity %s needs exactly one of key or certificate", name)
		}
		if err := c.validateAccess(tomlPath("identities", name, "connections"), id.Connections); err != nil {
			return err
		}
		for rule, r := range id.Rules {
			id.Rules[rule] = r.Fold()
		}
		if id.Certificate {
			continue
		}
		fingerprint, err := KeyFingerprint(id.Key)
		if err != nil {
			return fmt.Errorf("identity %s: %w", name, err)
		}
		if _, exists := c.NameByFingerprint[fingerprint]; exists {
			return fmt.Errorf("identity %s shares another identity's public key", name)
		}
		c.NameByFingerprint[fingerprint] = name
	}
	return nil
}

// A certificate acts as the identity its key ID names, unless that identity signs in with a key.
func (c *Config) BindCertificate(keyID string, principals []string) (groups []string, ok bool) {
	id, declared := c.Identities[keyID]
	if declared && !id.Certificate {
		return nil, false
	}
	groups = slices.Clone(principals)
	for _, g := range id.Groups {
		if !slices.Contains(groups, g) {
			groups = append(groups, g)
		}
	}
	return groups, true
}

func KeyFingerprint(authorizedKey string) (string, error) {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorizedKey))
	if err != nil {
		return "", err
	}
	return ssh.FingerprintSHA256(key), nil
}

func (c *Config) Principal(fingerprint string) (facts.Principal, bool) {
	name, ok := c.NameByFingerprint[fingerprint]
	return facts.Principal{Key: fingerprint, Name: name, Groups: c.Identities[name].Groups, Attributes: c.Identities[name].Attributes}, ok
}

func (c *Config) Spec(name string) (ConnectionSpec, error) {
	if spec, ok := c.specs[name]; ok {
		return spec, nil
	}
	connection := c.Connections[name]
	preset := c.Presets[connection.Preset]
	if preset == nil {
		return ConnectionSpec{}, fmt.Errorf("connection %s: unknown preset %s", name, connection.Preset)
	}
	spec := ConnectionSpec{Name: name, MatchOnly: connection.MatchOnly}

	var definition map[string]json.RawMessage
	if err := json.Unmarshal(preset.Source, &definition); err != nil {
		return ConnectionSpec{}, err
	}
	actions := map[string]map[string][]string{}
	for id, action := range preset.Catalog.Actions {
		if action.Effects != nil {
			actions[id] = map[string][]string{"effects": action.Effects}
		}
	}
	definition["catalog"], _ = json.Marshal(map[string]any{"actions": actions, "fields": preset.Catalog.Fields})
	spec.Definition, _ = json.Marshal(definition)

	setup, _ := json.Marshal(preset.Catalog.Connection)
	if preset.Catalog.Connection == nil {
		setup = []byte(`{}`)
	}
	var protocols map[string]any
	if err := facts.DecodeNumbers(setup, &protocols); err != nil {
		return ConnectionSpec{}, err
	}
	if connection.Setup != nil {
		patch, err := facts.JSON[map[string]any](connection.Setup)
		if err != nil {
			return ConnectionSpec{}, err
		}
		mergePatch(protocols, patch)
	}
	if len(protocols) != 1 {
		return ConnectionSpec{}, fmt.Errorf("connection %s must have one kind", name)
	}
	for protocol, value := range protocols {
		spec.Protocol = protocol
		spec.Config, _ = json.Marshal(value)
	}

	options := connection.PolicyOptions
	options.Private = nil
	spec.Options, _ = json.Marshal(options)
	return spec, nil
}

// RFC 7396: a null removes a member and anything but an object replaces its target whole, so arrays keep their nulls.
func mergePatch(target, patch any) any {
	p, ok := patch.(map[string]any)
	if !ok {
		return patch
	}
	t, ok := target.(map[string]any)
	if !ok {
		t = map[string]any{}
	}
	for k, v := range p {
		if v == nil {
			delete(t, k)
		} else {
			t[k] = mergePatch(t[k], v)
		}
	}
	return t
}

func (c *Config) Edit(source string, changes []tomledit.Change, presets PresetLoader, operations OperationLister) (edited string, next *Config, rebuild func(connection string) bool, renamed map[string]string, err error) {
	edited, err = tomledit.Edit(source, changes)
	if err != nil {
		return "", nil, nil, nil, err
	}
	next, err = Load(edited, presets, operations)
	if err != nil {
		return "", nil, nil, nil, err
	}
	if reflect.DeepEqual(next, c) {
		return source, next, func(string) bool { return false }, nil, nil
	}
	networks := !slices.Equal(c.AllowNetworks, next.AllowNetworks)
	renamed = map[string]string{}
	for _, change := range changes {
		if len(change.Path) != 2 || len(change.From) != 2 || change.Path[0] != "connections" || change.From[0] != "connections" {
			continue
		}
		_, was := c.Connections[change.From[1]]
		if _, still := next.Connections[change.From[1]]; was && !still {
			renamed[change.Path[1]] = change.From[1]
		}
	}
	setup := func(connection string, matchOnly bool) bool {
		before, _ := c.Spec(cmp.Or(renamed[connection], connection))
		after, _ := next.Spec(connection)
		before.Name = after.Name
		// Match-only adds a fallback for unlisted requests without changing what a listed operation means.
		if !matchOnly {
			before.MatchOnly = after.MatchOnly
		}
		return !reflect.DeepEqual(before, after)
	}
	var stale []tomledit.Change
	for _, name := range slices.Sorted(maps.Keys(next.Identities)) {
		rules := next.Identities[name].Rules
		for _, id := range slices.Sorted(maps.Keys(rules)) {
			r, moved := rules[id], false
			r.Grants = slices.Clone(r.Grants)
			for i, cover := range r.Grants {
				for to, from := range renamed {
					if cover.Connection == from {
						r.Grants[i].Connection, moved = to, true
					}
				}
			}
			path := []string{"identities", name, "rules", id}
			// A rule the edit adds was written for the setup it leaves.
			if _, was := c.Identities[name].Rules[id]; was && slices.ContainsFunc(r.Grants, func(cover Cover) bool { return setup(cover.Connection, false) }) {
				stale = append(stale, tomledit.Change{Path: path, Delete: true})
			} else if moved {
				stale = append(stale, tomledit.Change{Path: path, Value: r})
			}
		}
	}
	if stale != nil {
		if edited, err = tomledit.Edit(edited, stale); err == nil {
			next, err = Load(edited, presets, operations)
		}
	}
	return edited, next, func(connection string) bool { return networks || setup(connection, true) }, renamed, err
}

// Access to a connection moves or goes with it; Edit renames the rules that name it.
func (c *Config) Cascade(changes []tomledit.Change) []tomledit.Change {
	cascaded := slices.Clone(changes)
	for _, change := range changes {
		if len(change.Path) != 2 || change.Path[0] != "connections" {
			continue
		}
		from, to := change.Path[1], ""
		switch {
		case len(change.From) == 2 && change.From[0] == "connections":
			from, to = change.From[1], change.Path[1]
		case !change.Delete:
			continue
		}
		var paths [][]string
		for _, name := range slices.Sorted(maps.Keys(c.Identities)) {
			paths = append(paths, []string{"identities", name, "connections", from})
		}
		for _, name := range slices.Sorted(maps.Keys(c.Groups)) {
			paths = append(paths, []string{"groups", name, "connections", from})
		}
		for _, path := range paths {
			if to == "" {
				cascaded = append(cascaded, tomledit.Change{Path: path, Delete: true})
			} else {
				cascaded = append(cascaded, tomledit.Change{Path: append(slices.Clone(path[:len(path)-1]), to), From: path})
			}
		}
	}
	return cascaded
}

// Every holder of a connection shares its action tree, so the owner view sends the tree once and each holder's settings by index.
type ownerResolved struct {
	Resolved
	Settings []Setting `json:"settings,omitempty"`
	Nodes    []int     `json:"nodes,omitempty"`
	// What requests naming each resource listed in the holder's blocks get, by kind, then selector.
	ByResource map[string]map[string]ownerResolved `json:"resources,omitempty"`
}

type OwnerConfig struct {
	Config
	Resolved       map[string]map[string]ownerResolved `json:"resolved"`
	ResolvedGroups map[string]map[string]ownerResolved `json:"resolved_groups"`
	ActionTrees    map[string][]ActionNode             `json:"action_trees"`
	Stale          map[string]map[string]string        `json:"stale,omitempty"`
}

func (c *Config) OwnerView() (OwnerConfig, error) {
	v := *c
	v.Connections = map[string]Connection{PerimeterConnection: builtinConnection}
	for name, connection := range c.Connections {
		spec, err := c.Spec(name)
		if err != nil {
			return OwnerConfig{}, err
		}
		connection.Setup = map[string]json.RawMessage{spec.Protocol: spec.Config}
		v.Connections[name] = connection
	}
	owned := func(identity string, groups []string, connection string) ownerResolved {
		pack := func(r Resolved, t tiers) ownerResolved {
			o := ownerResolved{Resolved: r}
			o.Settings, o.Nodes = t.indexed(c.trees[connection])
			return o
		}
		r, t := c.resolve(identity, groups, connection, nil)
		o := pack(r, t)
		for _, b := range slices.Concat(t.blocks...) {
			for kind, selectors := range b.access.ByResource {
				if o.ByResource == nil {
					o.ByResource = map[string]map[string]ownerResolved{}
				}
				if o.ByResource[kind] == nil {
					o.ByResource[kind] = map[string]ownerResolved{}
				}
				for selector := range selectors {
					// Read as a name, with each ** standing for several parts, a selector is matched by the selectors that cover it.
					name := strings.ReplaceAll(selector, "**", "**/**")
					o.ByResource[kind][selector] = pack(c.resolve(identity, groups, connection, []facts.Resource{{Kind: kind, Name: name}}))
				}
			}
		}
		return o
	}
	resolved := map[string]map[string]ownerResolved{}
	for name, id := range c.Identities {
		resolved[name] = map[string]ownerResolved{}
		for _, connection := range c.connectionNames() {
			resolved[name][connection] = owned(name, id.Groups, connection)
		}
	}
	resolvedGroups := map[string]map[string]ownerResolved{}
	for name := range c.Groups {
		resolvedGroups[name] = map[string]ownerResolved{}
		for _, connection := range c.connectionNames() {
			// What a member with no access of its own gets.
			resolvedGroups[name][connection] = owned("", []string{name}, connection)
		}
	}
	return OwnerConfig{Config: v, Resolved: resolved, ResolvedGroups: resolvedGroups, ActionTrees: c.trees, Stale: c.staleRules()}, nil
}

func (c *Config) Effective() (string, error) {
	view, err := c.OwnerView()
	if err != nil {
		return "", err
	}
	v, err := facts.JSON[map[string]any](view)
	if err != nil {
		return "", err
	}
	ps := map[string]any{}
	for _, name := range c.connectionNames() {
		connection, _ := c.Connection(name)
		if ps[connection.Preset], err = facts.JSON[map[string]any](c.Preset(name)); err != nil {
			return "", err
		}
	}
	v["presets"] = ps
	return tomledit.Render(v)
}

func (c *Config) AgentView(p facts.Principal) (map[string]any, error) {
	own, resolved := map[string]Access{}, map[string]Resolved{}
	connections := map[string]any{}
	for _, name := range c.connectionNames() {
		r := c.Resolve(p.Name, p.Groups, name)
		if !r.Reaches {
			continue
		}
		connection, _ := c.Connection(name)
		resolved[name] = r
		connections[name] = map[string]any{"contents": connection.Contents, "strangers": connection.Strangers, "sends": connection.Sends, "policy_options": connection.PolicyOptions}
		if a, ok := c.Identities[p.Name].Connections[name]; ok {
			own[name] = a
		}
	}
	identity := map[string]any{"connections": own, "resolved": resolved}
	if rules := c.Identities[p.Name].Rules; len(rules) != 0 {
		identity["rules"] = rules
	}
	if stale := c.staleRules()[p.Name]; len(stale) != 0 {
		identity["stale"] = stale
	}
	return facts.JSON[map[string]any](map[string]any{"lattices": c.Lattices, "identities": map[string]any{p.Name: identity}, "connections": connections})
}

func (c *Config) GlobalView() (string, error) {
	view, err := facts.JSON[map[string]any](map[string]any{"groups": map[string]Group{GlobalGroup: c.Groups[GlobalGroup]}, "connections": c.Connections})
	if err != nil {
		return "", err
	}
	return tomledit.Render(view)
}

func proposalTargets(change tomledit.Change) []string {
	path := change.Path
	// Only the Perimeter builds a change that holds a Rule, so the changes a proposal carries never write one.
	if r, ok := change.Value.(Rule); ok {
		var targets []string
		for _, cover := range r.Fold().Grants {
			targets = append(targets, cover.Connection)
		}
		return slices.Compact(slices.Sorted(slices.Values(targets)))
	}
	switch {
	case len(path) >= 2 && path[0] == "connections" && path[1] != "":
		return []string{path[1]}
	case len(path) >= 4 && (path[0] == "identities" || path[0] == "groups") && path[1] != "" && path[2] == "connections" && path[3] != "":
		return []string{path[3]}
	}
	return nil
}

func ProposalChanges(p facts.Principal, changes []tomledit.Change, others bool) (map[string][]tomledit.Change, error) {
	groups := map[string][]tomledit.Change{}
	for _, change := range changes {
		targets := proposalTargets(change)
		if targets == nil || change.From != nil {
			return nil, errors.New("proposals may change only connection setup and access")
		}
		// Access to the Perimeter's own API is the owner's to grant, never a proposal's.
		if slices.Contains(targets, PerimeterConnection) {
			return nil, fmt.Errorf("proposals cannot change the %s connection", PerimeterConnection)
		}
		if !others && (change.Path[0] == "groups" || change.Path[0] == "identities" && change.Path[1] != p.Name) {
			return nil, errors.New("this identity may propose only connection setup and its own access")
		}
		for _, target := range targets {
			groups[target] = append(groups[target], change)
		}
	}
	return groups, nil
}

type Proposal struct {
	Source  string            `json:"source,omitempty"`
	Changes []tomledit.Change `json:"changes,omitempty"`
	Reason  string            `json:"reason"`
	Delete  [][]string        `json:"delete,omitempty"`
	// What one rule allows the proposer, for Minutes from its approval.
	Rules   []Cover `json:"rules,omitempty"`
	Minutes int     `json:"minutes,omitempty"`
}

func (p Proposal) ParseChanges(c *Config, identity string) ([]tomledit.Change, error) {
	source := p.Source != "" || p.Delete != nil
	if source == (p.Changes != nil) && (source || p.Rules == nil) {
		return nil, errors.New("proposal requires rules, or exactly one of a TOML fragment or structured changes")
	}
	changes := p.Changes
	if source {
		var err error
		if changes, err = tomledit.ParseFragment(p.Source); err != nil {
			return nil, err
		}
		for _, path := range p.Delete {
			changes = append(changes, tomledit.Change{Path: path, Delete: true})
		}
	}
	if _, declared := c.Identities[identity]; !declared && p.Rules != nil {
		return nil, errors.New("only a declared identity can propose rules")
	}
	// The proposer chooses what the rule covers and how many requests each part applies to; the rest is the Perimeter's.
	rule := Rule{Version: FactsVersion, Grants: slices.Clone(p.Rules), Requirements: []Requirement{}, Allow: true, Reason: p.Reason}
	var named []string
	for _, r := range p.Rules {
		if r.Action == "" || r.Uses < 0 {
			return nil, errors.New("a rule needs an action, and its uses cannot be negative")
		}
		if r.Connection != "" {
			named = append(named, r.Connection)
		}
	}
	// A connection the rules share is named once, for all of them.
	if named = slices.Compact(slices.Sorted(slices.Values(named))); len(named) == 1 {
		rule.Connection = named[0]
		for i := range rule.Grants {
			rule.Grants[i].Connection = ""
		}
	} else if slices.ContainsFunc(p.Rules, func(r Cover) bool { return r.Connection == "" }) {
		return nil, errors.New("a rule needs a connection unless the others name just one")
	}
	if count := len(changes) + len(p.Rules); count == 0 || count > maxProposalChanges {
		return nil, fmt.Errorf("proposal must contain 1-%d changes", maxProposalChanges)
	}
	if len(p.Rules) != 0 {
		changes = append(changes, tomledit.Change{Path: []string{"identities", identity, "rules", rand.Text()}, Value: rule})
	}
	return changes, nil
}

type Enrollment struct {
	Key        string                     `json:"key"`
	Routes     bool                       `json:"routes"`
	Restore    bool                       `json:"restore"`
	Attributes map[string]json.RawMessage `json:",embed"`
}

func (c *Config) ActionOff(p facts.Principal, action string) bool {
	op := c.ResolveAction(PerimeterConnection, action)
	return strictest(c.EffectModes(Facts{Principal: p, Connection: PerimeterConnection, Operation: op, Kind: KindOperation}, nil)).Mode == ModeOff
}

func (c *Config) Enroll(input map[string]Enrollment, enrolled map[string]bool, fields map[string]func(json.RawMessage) error) ([]tomledit.Change, error) {
	var changes []tomledit.Change
	for name, id := range input {
		fingerprint, err := KeyFingerprint(id.Key)
		if err != nil {
			return nil, err
		}
		attributes := map[string]any{}
		for key, raw := range id.Attributes {
			if fields[key] == nil {
				return nil, fmt.Errorf("an enrollment has no field %s", key)
			}
			if attributes[key], err = facts.JSON[any](raw); err != nil {
				return nil, err
			}
		}
		maps.DeleteFunc(attributes, func(_ string, value any) bool { return value == nil })
		if principal, ok := c.Principal(fingerprint); ok {
			existing := c.Identities[principal.Name]
			// A label or the owner policy may stop a device for now; only its access says it was revoked.
			if id.Routes && c.ActionOff(principal, RoutesPublish) {
				if !id.Restore {
					return nil, errors.New("device route access was revoked")
				}
				changes = append(changes, tomledit.Change{Path: []string{"identities", principal.Name, "connections", PerimeterConnection, "actions", RoutesPublish}, Value: ModeAllow})
			}
			for key, value := range attributes {
				if before, _ := facts.JSON[any](existing.Attributes[key]); !reflect.DeepEqual(value, before) {
					changes = append(changes, tomledit.Change{Path: []string{"identities", principal.Name, key}, Value: value})
				}
			}
			continue
		}
		if enrolled[fingerprint] && !id.Restore {
			return nil, errors.New("identity was revoked; restore access explicitly in the Perimeter")
		}
		if _, exists := c.Identities[name]; exists {
			return nil, errors.New("identity name belongs to another key")
		}
		value := map[string]any{"key": id.Key}
		if id.Routes {
			value["connections"] = map[string]Access{PerimeterConnection: {Actions: deviceActions}}
		}
		maps.Copy(value, attributes)
		changes = append(changes, tomledit.Change{Path: []string{"identities", name}, Value: value})
	}
	return changes, nil
}
