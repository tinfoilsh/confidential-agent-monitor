package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/spf13/cobra"
	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/bunker"
	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/profile"
	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/state"
	"github.com/tinfoilsh/confidential-agent-monitor/client/vm"
	"golang.org/x/term"
)

const (
	// The agent that is a shell routed through the Perimeter.
	shellAgent = "shell"
	// A bunker's name when none is given: this prefix and as many digits of a hash of its profile and project.
	bunkerPrefix     = "vm-"
	bunkerNameDigits = 32
	// A profile saved before bunkers had a choice of backend.
	firstBackend = "firecracker"
	// What a bunker's directory holds of its identity, and the mark of a workspace that was copied into it.
	bunkerRecord      = "state.json"
	bunkerKey         = "id"
	bunkerInitialized = "initialized"
	// What a bunker gets for the model connection of the agent it runs.
	agentAccess = "allow"
	// Where a launch profile's directory keeps its bunkers and their locks.
	instancesDirectory = "instances"
	locksDirectory     = "locks"
	directoryMode      = 0o700

	launchCommand  = "launch"
	stopCommand    = "stop"
	destroyCommand = "destroy"
	exportCommand  = "export"
)

var bunkerName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// bunkerOptions say which project's bunker a command is about.
type bunkerOptions struct {
	workspace, name, connection, output string
}

func (b *bunkerOptions) flags(c *cobra.Command) {
	c.Flags().StringVar(&b.workspace, "workspace", ".", "project directory")
	c.Flags().StringVar(&b.name, "name", "", "bunker identity name instead of one derived from the project directory")
}

// launch starts a project's bunker and runs an agent in it, or stops, exports or destroys that bunker.
func (in *invocation) launch(b bunkerOptions, agent string, arguments []string) error {
	launch, err := in.launchProfile()
	if err != nil {
		return err
	}
	if b.name != "" && !bunkerName.MatchString(b.name) {
		return errors.New("bunker name must contain only lowercase letters, digits and hyphens")
	}
	root := launch.Root
	workspace := profile.Resolve(b.workspace)
	home, _ := os.UserHomeDir()
	if workspace == profile.Resolve(home) || filepath.Dir(workspace) == workspace {
		return errors.New("choose a project directory, not your home or filesystem root")
	}
	if info, err := os.Stat(workspace); in.command == launchCommand && (err != nil || !info.IsDir()) {
		return errors.New("choose an existing project directory")
	}
	if resolved := profile.Resolve(root); workspace == resolved || strings.HasPrefix(resolved, workspace+string(filepath.Separator)) {
		return errors.New("the project contains the Perimeter's host credentials; choose a project outside the launch configuration directory")
	}
	identity := b.name
	if identity == "" {
		sum := sha256.Sum256([]byte(launch.ID + "\x00" + workspace))
		identity = bunkerPrefix + hex.EncodeToString(sum[:])[:bunkerNameDigits]
	}
	directory := filepath.Join(root, instancesDirectory, identity)
	settings := bunker.Settings{ProfileID: launch.ID, Root: root, Backend: launch.Backend, CPUs: launch.CPUs, Memory: launch.Memory, Disk: launch.Disk, Env: os.Environ()}
	if settings.Backend == "" {
		settings.Backend = firstBackend
	}
	if in.command == stopCommand {
		if err := bunker.Stop(directory); err != nil {
			return err
		}
		fmt.Println("Requested bunker shutdown; its disk and identity will be retained.")
		return nil
	}

	unlock, err := state.Lock(filepath.Join(root, locksDirectory, identity))
	if err != nil {
		return err
	}
	defer unlock()
	record := profile.Bunker{Name: identity, Workspace: workspace}
	recordPath := filepath.Join(directory, bunkerRecord)
	switch saved, err := state.Read(recordPath); {
	case err == nil:
		if err := json.Unmarshal(saved, &record); err != nil {
			return err
		}
		if record.Workspace != workspace || record.Name != identity {
			return errors.New("bunker state does not match this project")
		}
	case !errors.Is(err, os.ErrNotExist):
		return err
	case in.command != launchCommand:
		return errors.New("no Perimeter bunker is recorded for this project")
	default:
		if err := os.MkdirAll(directory, directoryMode); err != nil {
			return err
		}
		if err := record.Save(recordPath); err != nil {
			return err
		}
	}
	publicKey, err := state.Keypair(filepath.Join(directory, bunkerKey))
	if err != nil {
		return err
	}
	var opened *profile.Owner
	if in.command == launchCommand || in.command == destroyCommand {
		if opened, err = profile.Open(in.ctx, launch, root, ""); err != nil {
			return err
		}
		defer opened.Close()
	}
	if in.command == destroyCommand {
		running, err := bunker.EnsureStopped(directory)
		if err != nil {
			return err
		}
		running.Close()
		if err := profile.Revoke(in.ctx, opened.API, identity, publicKey); err != nil {
			return err
		}
		record.Revoked = true
		if err := record.Save(recordPath); err != nil {
			return err
		}
		if err := bunker.Remove(settings, directory); err != nil {
			return err
		}
		if err := os.RemoveAll(directory); err != nil {
			return err
		}
		fmt.Println("Revoked the Perimeter identity and destroyed the bunker.")
		return nil
	}
	if in.command == launchCommand && record.Revoked {
		return errors.New("this bunker is being destroyed; retry perimeter destroy")
	}
	if err := bunker.Preflight(settings.Backend, settings.Env); err != nil {
		return err
	}
	path, err := self()
	if err != nil {
		return err
	}
	var endpoint *bunker.Endpoint
	recipe, _ := vm.FindAgent(agent)
	connection, via := "", ""
	if in.command == launchCommand {
		if agent != shellAgent {
			if connection, via, err = profile.AgentConnection(opened.View, recipe, b.connection); err != nil {
				return err
			}
			if _, set := launch.Access[connection]; !set {
				launch.Access[connection] = profile.Access{Level: agentAccess}
			}
		}
		if err := profile.Enroll(in.ctx, opened.API, &record, recordPath, publicKey, launch.Access); err != nil {
			return err
		}
		host, port, err := profile.EndpointAddress(in.ctx, opened.Endpoint)
		if err != nil {
			return err
		}
		endpoint = &bunker.Endpoint{Host: host, Port: port}
		// The bunker reaches the Perimeter with its own identity from here on.
		opened.Close()
	} else if !exists(filepath.Join(directory, bunkerInitialized)) {
		return errors.New("this bunker has no initialized workspace to export")
	}

	started, err := bunker.Start(in.ctx, settings, directory, workspace, path, endpoint)
	if err != nil {
		return err
	}
	defer started.Close()
	if in.command == exportCommand {
		if err := started.Export(in.ctx, b.output); err != nil {
			return err
		}
		fmt.Println("Saved workspace archive to", b.output)
		return nil
	}
	command := append([]string{}, bunker.GuestCLI...)
	switch {
	case agent != shellAgent:
		command = append(command, "_agent", "--connection", connection, "--via", via)
		if launch.MCP && len(recipe.MCP) > 0 {
			command = append(command, "--mcp")
		}
		command = append(append(command, agent, "--"), arguments...)
	case len(arguments) > 0:
		command = append(append(command, "run", "--"), arguments...)
	default:
		command = append(command, shellAgent)
	}
	return in.runChild(started.Check, started.Exec(command, term.IsTerminal(int(os.Stdin.Fd()))), hostEnvironment())
}
