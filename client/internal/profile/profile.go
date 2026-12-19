// Package profile keeps the client's configuration: which Perimeter a profile uses, the pins and keys that go with
// it, and the owner calls that set a computer or a bunker up as one of the Perimeter's identities.
package profile

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/state"
)

const (
	launchVersion = 3
	// DefaultName is the profile a command uses when none is named.
	DefaultName = "default"
)

// What a launch profile's directory holds: the Perimeter's pinned host key, the newest generation of its state that
// was seen, the owner key of a local Perimeter, and for a paired computer its key and SSH configuration.
const (
	hostKeyFile    = "host_key"
	generationFile = "generation"
	ownerKeyFile   = "owner.key"
	pairedKeyFile  = "id"
	knownHostsFile = "known_hosts"
	sshConfigFile  = "ssh_config"
)

const (
	configFile          = ".config/perimeter/client.json"
	lockExtension       = ".lock"
	launchDirectory     = "launch"
	launchProfilesField = "launch_profiles"
	directoryMode       = 0o700
)

// A bunker's size when perimeter setup is given none, and what it may be set to.
const (
	DefaultCPUs   = 2
	DefaultMemory = 4096
	DefaultDisk   = 8

	minCPUs, maxCPUs     = 1, 32
	minMemory, maxMemory = 512, 65536
	minDisk, maxDisk     = 2, 128
)

// Launch is a profile saved by perimeter setup: a Perimeter, and how this computer runs bunkers on it.
type Launch struct {
	Version int    `json:"version"`
	ID      string `json:"id"`
	// Tinfoil names a Tinfoil-hosted Perimeter. A local one has OwnerURL and Endpoint instead.
	Tinfoil  string            `json:"tinfoil,omitempty"`
	OwnerURL string            `json:"owner_url,omitempty"`
	Endpoint string            `json:"endpoint,omitempty"`
	Root     string            `json:"root"`
	Backend  string            `json:"backend"`
	CPUs     int               `json:"cpus"`
	Memory   int               `json:"memory"`
	Disk     int               `json:"disk"`
	Access   map[string]Access `json:"access"`
	MCP      bool              `json:"mcp"`
}

// Access is what a new bunker may do with a connection.
type Access struct {
	Level string `json:"level"`
}

// Client is a profile a user writes by hand: the SSH alias that reaches a Perimeter, and the connections to use.
type Client struct {
	SSHHost     string   `json:"ssh_host"`
	SSHConfig   string   `json:"ssh_config"`
	Connections []string `json:"connections"`
}

// Home is the user's home directory, which the account tells when the environment does not.
func Home() string {
	if home, err := os.UserHomeDir(); err == nil {
		return home
	}
	if account, err := user.Current(); err == nil {
		return account.HomeDir
	}
	return ""
}

// DefaultConfig is where the client keeps its profiles.
func DefaultConfig() string {
	return filepath.Join(Home(), configFile)
}

// Expand replaces a leading ~ with the home directory and makes the path absolute.
func Expand(path string) string {
	if home := Home(); home != "" && (path == "~" || strings.HasPrefix(path, "~/")) {
		path = filepath.Join(home, path[1:])
	}
	if absolute, err := filepath.Abs(path); err == nil {
		return absolute
	}
	return path
}

// Resolve is Expand with the symbolic links of the part of the path that exists followed.
func Resolve(path string) string {
	path = Expand(path)
	for rest := ""; ; {
		if resolved, err := filepath.EvalSymlinks(path); err == nil {
			return filepath.Join(resolved, rest)
		}
		parent := filepath.Dir(path)
		if parent == path {
			return filepath.Join(path, rest)
		}
		path, rest = parent, filepath.Join(filepath.Base(path), rest)
	}
}

var validName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

// Name is the profile a command uses: name, or "default" when none is given.
func Name(name string) (string, error) {
	if name == "" {
		name = DefaultName
	}
	if !validName.MatchString(name) {
		return "", errors.New("profile name must contain only letters, digits, underscores and hyphens")
	}
	return name, nil
}

// config is the client's configuration file. Parts this client does not know are kept as they are.
type config map[string]json.RawMessage

func readConfig(path string) (config, error) {
	data, err := state.Read(path)
	if errors.Is(err, os.ErrNotExist) {
		return config{}, nil
	}
	if err != nil {
		return nil, err
	}
	var c config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if c == nil {
		c = config{}
	}
	return c, nil
}

func (c config) launches() (map[string]json.RawMessage, error) {
	launches := map[string]json.RawMessage{}
	if raw, has := c[launchProfilesField]; has {
		if err := json.Unmarshal(raw, &launches); err != nil {
			return nil, fmt.Errorf("%s: %w", launchProfilesField, err)
		}
	}
	// A null in the file leaves no map to add a profile to.
	if launches == nil {
		launches = map[string]json.RawMessage{}
	}
	return launches, nil
}

// LoadLaunch reads the launch profile called name from the configuration at path.
func LoadLaunch(path, name string) (Launch, error) {
	var launch Launch
	c, err := readConfig(path)
	if err != nil {
		return launch, err
	}
	launches, err := c.launches()
	if err != nil {
		return launch, err
	}
	raw, saved := launches[name]
	if !saved {
		return launch, errors.New("run perimeter setup first for this profile")
	}
	if err := json.Unmarshal(raw, &launch); err != nil {
		return launch, err
	}
	if launch.Version != launchVersion {
		return launch, errors.New("this launch profile is from an older Perimeter; run perimeter setup with a new --profile")
	}
	if launch.Access == nil {
		launch.Access = map[string]Access{}
	}
	return launch, nil
}

// HasLaunch reports whether the configuration at path has a launch profile called name, of any version.
func HasLaunch(path, name string) bool {
	c, err := readConfig(path)
	if err != nil {
		return false
	}
	launches, err := c.launches()
	_, saved := launches[name]
	return err == nil && saved
}

func saveLaunch(path string, c config, name string, launch Launch) error {
	launches, err := c.launches()
	if err != nil {
		return err
	}
	if launches[name], err = json.Marshal(launch); err != nil {
		return err
	}
	if c[launchProfilesField], err = json.Marshal(launches); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return state.Write(path, append(data, '\n'))
}

// LoadClient reads the hand-written profile called name from the configuration at path.
func LoadClient(path, name string) (Client, error) {
	var client Client
	fail := func(err error) (Client, error) {
		return client, fmt.Errorf("cannot load profile %q from %s: %w", name, path, err)
	}
	data, err := os.ReadFile(Expand(path))
	if err != nil {
		return fail(err)
	}
	var c struct {
		Profiles map[string]json.RawMessage `json:"profiles"`
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return fail(err)
	}
	raw, saved := c.Profiles[name]
	if !saved || !strings.HasPrefix(strings.TrimSpace(string(raw)), "{") {
		return fail(errors.New("no such profile"))
	}
	if err := json.Unmarshal(raw, &client); err != nil {
		return fail(err)
	}
	return client, nil
}
