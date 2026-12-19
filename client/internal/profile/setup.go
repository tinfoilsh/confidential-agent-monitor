package profile

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/state"
	"github.com/tinfoilsh/confidential-agent-monitor/client/vm"
	"golang.org/x/term"
)

const (
	// Where a Perimeter started by dev/setup listens, which perimeter setup offers when it asks.
	defaultOwnerURL = "http://127.0.0.1:8080"
	defaultEndpoint = "127.0.0.1:2223"
	profileIDBytes  = 16
	freshPattern    = ".perimeter-"
)

// The access a new bunker may be given to a connection.
var accessLevels = []string{"read", "ask", "allow"}

// Options are what perimeter setup was asked for. An empty OwnerURL or Endpoint is asked for in a terminal.
type Options struct {
	Config       string
	Profile      string
	Tinfoil      string
	OwnerURL     string
	OwnerKeyFile string
	Endpoint     string
	Backend      string
	CPUs         int
	Memory       int
	Disk         int
	Access       []string
	MCP          bool
}

// ask returns value, or what the user answers to prompt in a terminal, or the default.
func ask(in *os.File, out io.Writer, value, prompt, fallback string) (string, error) {
	if value != "" {
		return value, nil
	}
	if !term.IsTerminal(int(in.Fd())) {
		if fallback != "" {
			return fallback, nil
		}
		return "", fmt.Errorf("%s is required; use perimeter setup --help for noninteractive options", prompt)
	}
	fmt.Fprintf(out, "%s [%s]: ", prompt, fallback)
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	if answer := strings.TrimSpace(line); answer != "" {
		return answer, nil
	}
	return fallback, nil
}

// Setup saves a launch profile for a Perimeter after reaching its owner API, and pairs this computer with a hosted
// Perimeter that the default profile names.
func Setup(ctx context.Context, options Options, in *os.File, out io.Writer) error {
	name, err := Name(options.Profile)
	if err != nil {
		return err
	}
	path := Resolve(options.Config)
	unlock, err := state.Lock(strings.TrimSuffix(path, filepath.Ext(path)) + lockExtension)
	if err != nil {
		return err
	}
	defer unlock()
	c, err := readConfig(path)
	if err != nil {
		return err
	}
	launches, err := c.launches()
	if err != nil {
		return err
	}
	// A profile set up again keeps its id, because its bunkers are named after it.
	var existing Launch
	raw, replaced := launches[name]
	if replaced {
		json.Unmarshal(raw, &existing)
	}
	root := filepath.Join(filepath.Dir(path), launchDirectory, name)
	if err := os.MkdirAll(root, directoryMode); err != nil {
		return err
	}
	if options.CPUs < minCPUs || options.CPUs > maxCPUs || options.Memory < minMemory || options.Memory > maxMemory || options.Disk < minDisk || options.Disk > maxDisk {
		return fmt.Errorf("choose %d–%d CPUs, %d–%d MiB of memory and a %d–%d GiB disk", minCPUs, maxCPUs, minMemory, maxMemory, minDisk, maxDisk)
	}
	launch := Launch{Version: launchVersion, ID: existing.ID, Root: root, Backend: options.Backend,
		CPUs: options.CPUs, Memory: options.Memory, Disk: options.Disk, Access: map[string]Access{}, MCP: options.MCP}
	key := ""
	if options.Tinfoil != "" {
		launch.Tinfoil = options.Tinfoil
	} else {
		if launch.OwnerURL, err = ask(in, out, options.OwnerURL, "Perimeter owner URL", defaultOwnerURL); err != nil {
			return err
		}
		if launch.Endpoint, err = ask(in, out, options.Endpoint, "Perimeter SSH endpoint as reached by this host", defaultEndpoint); err != nil {
			return err
		}
		if _, _, err := EndpointAddress(ctx, launch.Endpoint); err != nil {
			return err
		}
		switch {
		case options.OwnerKeyFile != "":
			saved, err := state.Read(Expand(options.OwnerKeyFile))
			if err != nil {
				return err
			}
			key = string(saved)
		case term.IsTerminal(int(in.Fd())):
			fmt.Fprint(os.Stderr, "Perimeter owner key or passphrase (saved only on this host): ")
			typed, err := term.ReadPassword(int(in.Fd()))
			fmt.Fprintln(os.Stderr)
			if err != nil {
				return err
			}
			key = string(typed)
		default:
			return errors.New("pass --owner-key-file pointing to an owner-only file")
		}
	}
	// A profile set up again may name another Perimeter: its saved pins stay until the new ones are written.
	fresh, err := os.MkdirTemp(root, freshPattern)
	if err != nil {
		return err
	}
	defer os.RemoveAll(fresh)
	owner, err := Open(ctx, launch, fresh, key)
	if err != nil {
		return err
	}
	defer owner.Close()
	for _, item := range options.Access {
		connection, level, found := strings.Cut(item, "=")
		if _, exists := owner.View.Config.Connections[connection]; !found || !exists || !slices.Contains(accessLevels, level) {
			return fmt.Errorf("invalid connection access %q; use an existing connection and read, ask or allow", item)
		}
		launch.Access[connection] = Access{level}
	}
	if options.Tinfoil != "" && name == DefaultName {
		if err := Pair(ctx, owner, root); err != nil {
			return err
		}
	}
	pins, err := os.ReadDir(fresh)
	if err != nil {
		return err
	}
	for _, pin := range pins {
		data, err := os.ReadFile(filepath.Join(fresh, pin.Name()))
		if err == nil {
			err = state.Write(filepath.Join(root, pin.Name()), data)
		}
		if err != nil {
			return err
		}
	}
	saved := filepath.Join(root, ownerKeyFile)
	if key != "" {
		err = state.Write(saved, []byte(key))
	} else if err = os.Remove(saved); errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err != nil {
		return err
	}
	if launch.ID == "" {
		id := make([]byte, profileIDBytes)
		rand.Read(id)
		launch.ID = hex.EncodeToString(id)
	}
	if err := saveLaunch(path, c, name, launch); err != nil {
		return err
	}
	verb, kept := "Saved", ""
	if replaced {
		verb = "Replaced"
	}
	if key != "" {
		kept = " Owner key stays in " + saved + "."
	}
	fmt.Fprintf(out, "%s launch profile '%s'.%s\n", verb, name, kept)
	prefix := "perimeter"
	if name != DefaultName {
		prefix += " --profile " + name
	}
	var agents []string
	for _, agent := range vm.Agents() {
		agents = append(agents, agent.Name)
	}
	fmt.Fprintf(out, "From a project directory, run: %s launch AGENT, where AGENT is shell or one of %s\n", prefix, strings.Join(agents, ", "))
	return nil
}
