package main

import (
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/bunker"
	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/profile"
	"github.com/tinfoilsh/confidential-agent-monitor/client/vm"
)

const (
	defaultTimeout = 300 * time.Second
	defaultListen  = "127.0.0.1:8400"
	defaultShell   = "/bin/bash"
)

// What a bunker's image ships: sing-box where this client runs the routing, and the routing service in a Tinfoil
// bunker. The commands that only make sense inside a bunker appear where these are.
const (
	singBox        = "/usr/local/bin/sing-box"
	routingService = "/usr/local/libexec/perimeter-network"
)

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// usageError is a command line the client cannot act on.
type usageError struct{ error }

// group is a command that only holds other commands.
func group(use, short string, commands ...*cobra.Command) *cobra.Command {
	c := &cobra.Command{Use: use, Short: short, Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		return usageError{fmt.Errorf("choose a command; see %s --help", c.CommandPath())}
	}}
	c.AddCommand(commands...)
	return c
}

func agentNames() []string {
	var names []string
	for _, agent := range vm.Agents() {
		names = append(names, agent.Name)
	}
	return names
}

func newRoot(in *invocation) *cobra.Command {
	var timeout float64
	root := group("perimeter", "Discover and use the connections available to this agent.")
	root.Long = root.Short + "\n\nCommands use your paired SSH identity and follow Perimeter policy."
	root.Version = version
	root.SetVersionTemplate("perimeter {{.Version}}\n")
	root.SilenceUsage, root.SilenceErrors = true, true
	root.CompletionOptions.DisableDefaultCmd = true
	flags := root.PersistentFlags()
	flags.StringVar(&in.sshHost, "ssh-host", "", "SSH host alias (default: MONITOR_SSH_HOST or perimeter)")
	flags.StringVar(&in.sshConfig, "ssh-config", "", "SSH configuration file (default: MONITOR_SSH_CONFIG)")
	flags.StringVar(&in.profile, "profile", "", "local profile in the client configuration")
	flags.StringVar(&in.clientConfig, "client-config", profile.DefaultConfig(), "client profiles JSON file")
	flags.Float64Var(&timeout, "timeout", defaultTimeout.Seconds(), "request timeout in seconds")
	root.PersistentPreRunE = func(c *cobra.Command, _ []string) error {
		if timeout <= 0 || math.IsInf(timeout, 0) || math.IsNaN(timeout) {
			return errors.New("--timeout must be a positive, finite number")
		}
		in.timeout = time.Duration(timeout * float64(time.Second))
		in.command = c.Name()
		// The guest's init takes its signals itself.
		if in.command != guestCommand {
			in.watchSignals()
		}
		return nil
	}

	root.AddCommand(newPolicy(in), newRun(in), newShell(in), newMCP(in), newConnections(in), newCatalog(in))
	// A bunker routes all traffic through the Perimeter already: its shells need only the placeholders and Git setup.
	if exists(singBox) {
		root.AddCommand(&cobra.Command{Use: "network", Short: "run the system-wide SSH/TUN service (root only)", Args: cobra.NoArgs,
			RunE: func(*cobra.Command, []string) error { return in.network() }})
	}
	if exists(singBox) || exists(routingService) {
		root.AddCommand(&cobra.Command{Use: "env", Short: "print exports of credential placeholders and Git setup for this shell", Args: cobra.NoArgs,
			RunE: func(*cobra.Command, []string) error { return in.env() }})
	}
	root.AddCommand(newSetup(in), newLaunch(in), newBunker(in, destroyCommand, "revoke the project's Perimeter identity and destroy its bunker"),
		newBunker(in, stopCommand, "stop the project's running bunker and retain its disk"), newExport(in), newActivity(in))
	root.AddCommand(hidden(in)...)
	in.markStarts(root)
	return root
}

// markStarts notes when a command begins to run, which is when its command line was understood.
func (in *invocation) markStarts(c *cobra.Command) {
	if run := c.RunE; run != nil {
		c.RunE = func(c *cobra.Command, args []string) error {
			in.started = true
			return run(c, args)
		}
	}
	for _, sub := range c.Commands() {
		in.markStarts(sub)
	}
}

func newPolicy(in *invocation) *cobra.Command {
	var ownerURL, ownerKeyFile string
	var asJSON, global, effective bool
	show := &cobra.Command{Use: "show", Short: "show the policy view available to this identity as TOML", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if ownerURL != "" || ownerKeyFile != "" || effective {
				return in.ownerShow(ownerURL, ownerKeyFile, effective, asJSON)
			}
			return in.policyShow(global, asJSON)
		}}
	show.Flags().BoolVar(&asJSON, "json", false, "show the response as JSON")
	show.Flags().BoolVar(&global, "global", false, "show the global group and every connection instead; needs policy.read.global")
	show.Flags().BoolVar(&effective, "effective", false, "expand presets and defaults; requires owner authentication")

	// The agent's commands use its SSH identity, which the owner options would contradict.
	agentOnly := func() error {
		if ownerURL != "" || ownerKeyFile != "" {
			return errors.New("explain and proposal commands use the agent's SSH identity; omit owner options")
		}
		return nil
	}
	status := &cobra.Command{Use: "status ID", Short: "show the current state of one submitted proposal", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := agentOnly(); err != nil {
				return err
			}
			return in.policyStatus(args[0])
		}}
	var explainJSON bool
	explain := &cobra.Command{Use: "explain CONNECTION [ACTION]", Short: "show why this identity gets each effect's mode on a connection",
		Long: "Show why this identity gets each effect's mode on a connection. ACTION is a catalog action, unknown, or admission, and adds the decision a request would get.",
		Args: cobra.RangeArgs(1, 2),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := agentOnly(); err != nil {
				return err
			}
			return in.policyExplain(args[0], strings.Join(args[1:], ""), explainJSON)
		}}
	explain.Flags().BoolVar(&explainJSON, "json", false, "show the response as JSON")

	var proposal proposalOptions
	propose := &cobra.Command{Use: "propose [FILE]", Short: "submit connection changes for owner review",
		Long: "Submit connection changes for owner review. FILE is TOML, or - for stdin.", Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := agentOnly(); err != nil {
				return err
			}
			proposal.file = strings.Join(args, "")
			return in.policyPropose(proposal)
		}}
	propose.Flags().StringVar(&proposal.changes, "changes", "", "structured Change[] JSON `FILE`, or - for stdin")
	propose.Flags().StringVar(&proposal.rules, "rules", "", "Rule[] JSON `FILE`, or - for stdin; each rule allows this identity a connection's action")
	propose.Flags().IntVar(&proposal.minutes, "minutes", 0, "how long the rules last once approved")
	propose.Flags().StringVar(&proposal.reason, "reason", "", "explain why the connection change is needed")
	propose.Flags().StringArrayVar(&proposal.deletions, "delete", nil, "connection-scoped JSON Pointer to remove; repeat for multiple deletions")
	propose.MarkFlagRequired("reason")

	diff := &cobra.Command{Use: "diff FILE", Short: "validate and preview a replacement policy", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return in.ownerReplace(ownerURL, ownerKeyFile, args[0], false)
		}}
	apply := &cobra.Command{Use: "apply FILE", Short: "apply a replacement policy", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return in.ownerReplace(ownerURL, ownerKeyFile, args[0], true)
		}}

	policy := group("policy", "inspect policy views and propose TOML edits", show, status, explain, propose, diff, apply)
	policy.PersistentFlags().StringVar(&ownerURL, "owner-url", "", "owner API URL for the full source, diff and apply")
	policy.PersistentFlags().StringVar(&ownerKeyFile, "owner-key-file", "", "owner key or passphrase file; never needed for agent proposals")
	return policy
}

func newRun(in *invocation) *cobra.Command {
	var connections []string
	c := &cobra.Command{Use: "run [--connection NAME]... -- COMMAND [ARG ...]", Short: "run a local command through the Perimeter",
		RunE: func(_ *cobra.Command, args []string) error {
			if len(args) == 0 {
				return errors.New("usage: perimeter run [--connection NAME] -- COMMAND [ARG ...]")
			}
			return in.managed(connections, args, "")
		}}
	// Everything from the command's first word on is the command's own.
	c.Flags().SetInterspersed(false)
	c.Flags().StringArrayVar(&connections, "connection", nil, "HTTP connection to use; repeat for several")
	return c
}

func newShell(in *invocation) *cobra.Command {
	var connections []string
	var shell string
	c := &cobra.Command{Use: "shell", Short: "start a local bash or zsh with Perimeter routing", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if shell == "" {
				if shell = os.Getenv("SHELL"); shell == "" {
					shell = defaultShell
				}
			}
			return in.managed(connections, nil, shell)
		}}
	c.Flags().StringArrayVar(&connections, "connection", nil, "HTTP connection to use; repeat for several")
	c.Flags().StringVar(&shell, "shell", "", "bash or zsh executable; startup files are skipped (default: $SHELL)")
	return c
}

func newMCP(in *invocation) *cobra.Command {
	var listen string
	serve := &cobra.Command{Use: "serve", Short: "serve each ready MCP connection on loopback", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return in.mcp(listen) }}
	serve.Flags().StringVar(&listen, "listen", defaultListen, "loopback IP:first port; uses consecutive ports, or free ports with port 0")
	return group("mcp", "connect MCP clients to the Perimeter", serve)
}

func newConnections(in *invocation) *cobra.Command {
	var asJSON bool
	c := &cobra.Command{Use: "connections", Short: "list reachable connections and their current status", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return in.connections(asJSON) }}
	c.Flags().BoolVar(&asJSON, "json", false, "include host and access settings as JSON")
	return c
}

func newCatalog(in *invocation) *cobra.Command {
	var asJSON bool
	c := &cobra.Command{Use: "catalog", Short: "list connection types available for owner-reviewed setup", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return in.catalog(asJSON) }}
	c.Flags().BoolVar(&asJSON, "json", false, "show complete safe catalog metadata as JSON")
	return c
}

func newSetup(in *invocation) *cobra.Command {
	options := profile.Options{Backend: bunker.DefaultBackend()}
	c := &cobra.Command{Use: "setup", Short: "configure one-command Linux bunker launch", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			options.Config, options.Profile = in.clientConfig, in.profile
			return profile.Setup(in.ctx, options, os.Stdin, os.Stdout)
		}}
	flags := c.Flags()
	flags.StringVar(&options.Tinfoil, "tinfoil", "", "a Tinfoil-hosted Perimeter `NAME`, reached with tinfoil perimeter open; replaces the owner and endpoint options")
	flags.StringVar(&options.OwnerURL, "owner-url", "", "unlocked Perimeter owner API URL")
	flags.StringVar(&options.OwnerKeyFile, "owner-key-file", "", "owner-only file containing a key or passphrase; otherwise prompt privately")
	flags.StringVar(&options.Endpoint, "endpoint", "", "Perimeter SSH HOST:PORT as reached by this host")
	flags.Var(&choice{value: &options.Backend, allowed: bunker.Backends}, "backend", "isolation for bunkers: "+strings.Join(bunker.Backends, ", "))
	flags.IntVar(&options.CPUs, "cpus", profile.DefaultCPUs, "VM CPU count")
	flags.IntVar(&options.Memory, "memory", profile.DefaultMemory, "VM memory in MiB")
	flags.IntVar(&options.Disk, "disk-size", profile.DefaultDisk, "VM disk size in GiB")
	flags.StringArrayVar(&options.Access, "access", nil, "initial connection access NAME=read|ask|allow; repeat for several")
	flags.BoolVar(&options.MCP, "mcp", false, "also connect agents that support it to the Perimeter's MCP connections")
	return c
}

// choice is a flag that takes one of a few values. What value holds at first is the default.
type choice struct {
	value   *string
	allowed []string
}

func (c *choice) String() string { return *c.value }
func (c *choice) Type() string   { return "string" }
func (c *choice) Set(value string) error {
	for _, allowed := range c.allowed {
		if value == allowed {
			*c.value = value
			return nil
		}
	}
	return fmt.Errorf("choose from %s", strings.Join(c.allowed, ", "))
}

func newLaunch(in *invocation) *cobra.Command {
	var b bunkerOptions
	agents := strings.Join(agentNames(), ", ")
	c := &cobra.Command{Use: launchCommand + " AGENT [-- ARGUMENT ...]", Short: "launch an agent in a Perimeter-connected Linux bunker",
		Long: "Launch an agent in a Perimeter-connected Linux bunker. AGENT is " + agents + ", or shell for a shell routed through the Perimeter. " +
			"The arguments are passed to the agent, or are a command to run instead of the shell.",
		Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if _, known := vm.FindAgent(args[0]); !known && args[0] != shellAgent {
				return fmt.Errorf("unknown agent %q; choose %s or %s", args[0], agents, shellAgent)
			}
			return in.launch(b, args[0], args[1:])
		}}
	b.flags(c)
	c.Flags().StringVar(&b.connection, "connection", "", "model connection for the agent (default: the only one of a kind it supports)")
	return c
}

func newBunker(in *invocation, name, short string) *cobra.Command {
	var b bunkerOptions
	c := &cobra.Command{Use: name, Short: short, Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error { return in.launch(b, "", nil) }}
	b.flags(c)
	return c
}

func newExport(in *invocation) *cobra.Command {
	var b bunkerOptions
	c := &cobra.Command{Use: exportCommand, Short: "save the bunker's workspace as a tar archive", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return in.launch(b, "", nil) }}
	b.flags(c)
	c.Flags().StringVar(&b.output, "output", "", "new archive `FILE` to create on this host")
	c.MarkFlagRequired("output")
	return c
}

func newActivity(in *invocation) *cobra.Command {
	var follow, asJSON bool
	c := &cobra.Command{Use: "activity", Short: "browse and answer the Perimeter's recent requests as its owner",
		Long: `Browse and answer the Perimeter's recent requests as its owner. In a terminal, arrows or j and k select a
request; a allows it once, t allows it for 15 minutes, d denies it and q quits. Outside a terminal the requests are
printed once, oldest first.`,
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return in.activity(follow, asJSON) }}
	c.Flags().BoolVar(&follow, "follow", false, "print new and changed requests as lines; ring the terminal bell when one needs approval")
	c.Flags().BoolVar(&asJSON, "json", false, "print each request as a JSON line")
	return c
}

// hidden are the commands the client runs itself: in a bunker's guest, as an SSH transport, as Git's credential
// helper and from install.sh.
func hidden(in *invocation) []*cobra.Command {
	var connection, via string
	var mcp bool
	agent := &cobra.Command{Use: "_agent AGENT [-- ARGUMENT ...]", Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return in.guestAgent(args[0], args[1:], connection, via, mcp)
		}}
	agent.Flags().SetInterspersed(false)
	agent.Flags().StringVar(&connection, "connection", "", "")
	agent.Flags().StringVar(&via, "via", "", "")
	agent.Flags().BoolVar(&mcp, "mcp", false, "")
	agent.MarkFlagRequired("connection")
	agent.MarkFlagRequired("via")

	var daemon daemonOptions
	pair := &cobra.Command{Use: "_pair-daemon", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error { return in.pairDaemon(daemon) }}
	pair.Flags().StringVar(&daemon.ownerURL, "owner-url", "", "")
	pair.Flags().StringVar(&daemon.ownerKeyFile, "owner-key-file", "", "")
	pair.Flags().StringVar(&daemon.endpoint, "endpoint", "", "")
	pair.Flags().StringVar(&daemon.directory, "directory", "", "")
	for _, name := range []string{"owner-url", "owner-key-file", "endpoint", "directory"} {
		pair.MarkFlagRequired(name)
	}

	commands := []*cobra.Command{agent, pair,
		{Use: "_vm-connect SOCKET", Args: cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error { return bunker.VsockConnect(args[0], os.Stdin, os.Stdout) }},
		// The guest's init and Git's helper take their arguments as they are.
		{Use: guestCommand, DisableFlagParsing: true, RunE: func(_ *cobra.Command, args []string) error { return in.guest(args) }},
		{Use: "_git-credential", DisableFlagParsing: true, RunE: func(_ *cobra.Command, args []string) error { return in.gitCredential(args) }},
	}
	for _, c := range commands {
		c.Hidden = true
	}
	return commands
}
