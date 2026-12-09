package config

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/tinfoilsh/confidential-agent-monitor/connector/catalog"
)

type connectionDefaults struct {
	Contents  string `json:"contents"`
	Sends     string `json:"sends"`
	Strangers bool   `json:"strangers"`
	Exclusive bool   `json:"exclusive,omitempty"`
}

var sshProtocols = []string{"ssh", "sftp"}

// A preset that states no defaults takes those of its protocol.
func ComposePresets(presets map[string]*catalog.Preset) error {
	if err := catalog.Compose(presets); err != nil {
		return err
	}
	for name, p := range presets {
		for action, a := range p.Catalog.Actions {
			if a.Effects != nil && !ValidEffects(a.Effects) {
				return fmt.Errorf("preset %s: invalid effects for action %s", name, action)
			}
		}
		if p.Catalog.Defaults != nil {
			var stated map[string]any
			if json.Unmarshal(p.Catalog.Defaults, &stated) != nil || stated == nil {
				return fmt.Errorf("preset %s: defaults must be an object", name)
			}
			continue
		}
		defaults := connectionDefaults{Contents: AudienceMe, Sends: AudienceMe, Strangers: true}
		switch {
		case p.Catalog.Connection["mcp"] != nil:
			defaults.Contents = AudienceTeam
		case p.Catalog.Connection["http"] != nil:
			defaults.Contents, defaults.Sends = AudienceTeam, AudienceAnyone
		case slices.ContainsFunc(sshProtocols, func(protocol string) bool { return p.Catalog.Connection[protocol] != nil }):
			defaults.Exclusive = true
		}
		p.Catalog.Defaults, _ = json.Marshal(defaults)
	}
	return nil
}

type CatalogEntry struct {
	*catalog.Catalog
	Title string `json:"title"`
}

func CatalogEntries(cfg *Config) (entries map[string]CatalogEntry, digest string, err error) {
	used := map[string]bool{PerimeterConnection: true}
	for _, connection := range cfg.Connections {
		used[connection.Preset] = true
	}
	presets := map[string]*catalog.Preset{PerimeterConnection: perimeterPreset}
	maps.Copy(presets, cfg.Presets)
	entries = map[string]CatalogEntry{}
	for name, p := range presets {
		metadata := *p.Catalog
		entry := CatalogEntry{Catalog: &metadata, Title: p.Title}
		if !used[name] {
			metadata.Actions = nil
		}
		entries[name] = entry
	}
	raw, err := json.Marshal(entries)
	return entries, fmt.Sprintf("%x", sha256.Sum256(raw)), err
}
