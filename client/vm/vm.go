// Package vm holds what a local bunker is made of: the pinned kernel, image and tools, and how each agent starts.
package vm

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
)

//go:embed agents.json
var agentsJSON []byte

//go:embed assets.json
var assetsJSON []byte

// GuestShim is what the image's init runs from the seed disk: it starts the client the seed carries.
//
//go:embed guest.py
var GuestShim []byte

// Agent is how one coding agent runs in a bunker.
type Agent struct {
	Name    string            `json:"-"`
	Command []string          `json:"command"`
	Env     map[string]string `json:"env"`
	Unset   []string          `json:"unset"`
	// MCP is the arguments that point the agent at an MCP configuration file, written "{config}"; empty for an agent
	// that takes none.
	MCP []string `json:"mcp"`
	// Via lists the kinds of model connection the agent can use, most preferred first.
	Via []Via `json:"-"`
}

// Via is how an agent uses a model connection of one preset.
type Via struct {
	Preset string `json:"-"`
	// Key is the variable the agent reads its credential from.
	Key  string   `json:"key"`
	Args []string `json:"args"`
}

// ordered decodes a JSON object into its keys, in the order written, and their values.
func ordered(data []byte) (names []string, values map[string]json.RawMessage, err error) {
	if err = json.Unmarshal(data, &values); err != nil {
		return nil, nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.Token()
	for decoder.More() {
		name, _ := decoder.Token()
		names = append(names, name.(string))
		var skipped json.RawMessage
		if err = decoder.Decode(&skipped); err != nil {
			return nil, nil, err
		}
	}
	return names, values, nil
}

// Agents returns the agents a bunker can run, in the order the client lists them.
func Agents() []Agent {
	names, values, err := ordered(agentsJSON)
	if err != nil {
		panic("vm: agents.json: " + err.Error())
	}
	agents := make([]Agent, len(names))
	for i, name := range names {
		var shape struct {
			Via json.RawMessage `json:"via"`
		}
		err := json.Unmarshal(values[name], &agents[i])
		if err == nil {
			err = json.Unmarshal(values[name], &shape)
		}
		presets, vias, viaErr := ordered(shape.Via)
		if err = cmpErr(err, viaErr); err != nil {
			panic(fmt.Sprintf("vm: agents.json: %s: %v", name, err))
		}
		agents[i].Name = name
		for _, preset := range presets {
			via := Via{Preset: preset}
			if err := json.Unmarshal(vias[preset], &via); err != nil {
				panic(fmt.Sprintf("vm: agents.json: %s: %v", name, err))
			}
			agents[i].Via = append(agents[i].Via, via)
		}
	}
	return agents
}

func cmpErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// FindAgent returns the agent called name.
func FindAgent(name string) (Agent, bool) {
	for _, agent := range Agents() {
		if agent.Name == name {
			return agent, true
		}
	}
	return Agent{}, false
}

// Asset is a file a bunker needs, pinned by its SHA-256.
type Asset struct {
	// URL is where the file is, or File names it under the manifest's BaseURL.
	URL    string `json:"url"`
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
	// Member names the file to take from an archive.
	Member string `json:"member"`
}

// System is the kernel and image for one machine architecture.
type System struct {
	Kernel *Asset `json:"kernel"`
	Image  *Asset `json:"image"`
}

// Manifest pins everything a bunker downloads.
type Manifest struct {
	BaseURL     string            `json:"base_url"`
	Firecracker Asset             `json:"firecracker"`
	Vfkit       Asset             `json:"vfkit"`
	Systems     map[string]System `json:"-"`
}

// Location is where to download asset from.
func (m Manifest) Location(asset Asset) string {
	if asset.URL != "" {
		return asset.URL
	}
	return m.BaseURL + asset.File
}

// The architectures a bunker runs on, as uname names them.
const (
	X86   = "x86_64"
	ARM64 = "aarch64"
)

// Assets returns the manifest this client was built with, its systems keyed by architecture.
func Assets() Manifest {
	var manifest Manifest
	var systems map[string]json.RawMessage
	err := json.Unmarshal(assetsJSON, &manifest)
	if err == nil {
		err = json.Unmarshal(assetsJSON, &systems)
	}
	if err != nil {
		panic("vm: assets.json: " + err.Error())
	}
	manifest.Systems = map[string]System{}
	for _, arch := range []string{X86, ARM64} {
		if raw, pinned := systems[arch]; pinned {
			var system System
			if err := json.Unmarshal(raw, &system); err != nil {
				panic("vm: assets.json: " + arch + ": " + err.Error())
			}
			manifest.Systems[arch] = system
		}
	}
	return manifest
}
