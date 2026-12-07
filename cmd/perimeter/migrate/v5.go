package migrate

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/config"
	"github.com/tinfoilsh/confidential-agent-monitor/connector/catalog"
	"github.com/tinfoilsh/confidential-agent-monitor/core/tomledit"
)

const version6 = 6

// What the built-in device group granted on the perimeter connection.
var deviceActions = []string{config.RoutesPublish, config.PolicyRead, config.ProposalsOthers}

// Default access becomes the global group's, so a group already of that name moves aside rather than reach every identity.
// A device's group becomes the actions it granted, wherever the device's own access did not already decide them.
func upgradeV5(plain []byte, migration *Migration) ([]byte, *Migration, error) {
	var v5 struct {
		Version int    `json:"version"`
		Policy  string `json:"policy"`
	}
	if err := json.Unmarshal(plain, &v5); err != nil {
		return nil, nil, err
	}
	if v5.Version >= version6 {
		return plain, migration, nil
	}
	source, err := tomledit.Read(v5.Policy)
	if err != nil {
		return nil, nil, err
	}
	var changes []tomledit.Change
	groups, renamed := tomledit.Table(source, "groups"), config.GlobalGroup
	for i := 2; groups[renamed] != nil; i++ {
		renamed = fmt.Sprintf("%s-%d", config.GlobalGroup, i)
	}
	if renamed != config.GlobalGroup {
		changes = append(changes, tomledit.Change{Path: []string{"groups", renamed}, From: []string{"groups", config.GlobalGroup}})
	}
	identities := tomledit.Table(source, "identities")
	for _, name := range slices.Sorted(maps.Keys(identities)) {
		identity := tomledit.Table(identities, name)
		joined, _ := identity["groups"].([]any)
		kept := slices.DeleteFunc(slices.Clone(joined), func(g any) bool { return g == deviceGroup })
		if i := slices.Index(kept, any(config.GlobalGroup)); i >= 0 {
			kept[i] = renamed
		}
		if !slices.Equal(kept, joined) {
			changes = append(changes, tomledit.Change{Path: []string{"identities", name, "groups"}, Value: kept})
		}
		own := tomledit.Table(identity, "connections", config.PerimeterConnection, "actions")
		for _, action := range deviceActions {
			if len(kept) != len(joined) && !slices.ContainsFunc(catalog.Lineage(action), func(key string) bool { return own[key] != nil }) {
				changes = append(changes, tomledit.Change{Path: []string{"identities", name, "connections", config.PerimeterConnection, "actions", action}, Value: config.ModeAllow})
			}
		}
	}
	changes = append(changes, tomledit.Change{Path: []string{"groups", config.GlobalGroup, "connections"}, From: []string{"default_access"}})
	policy, err := tomledit.Edit(v5.Policy, changes)
	if err != nil {
		return nil, nil, err
	}
	if migration == nil && policy != v5.Policy {
		migration = &Migration{Policy: v5.Policy}
	}
	if renamed != config.GlobalGroup {
		migration.Notices = append(migration.Notices, Notice{Path: tomledit.Path("groups", renamed), Hint: "every identity is in the global group, so the group of that name moved here; a certificate naming it no longer joins it"})
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(plain, &doc); err != nil {
		return nil, nil, err
	}
	doc["version"], _ = json.Marshal(version6)
	doc["policy"], _ = json.Marshal(policy)
	plain, err = json.Marshal(doc)
	return plain, migration, err
}
