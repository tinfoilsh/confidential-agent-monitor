package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/client/agent"
	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/jsontext"
	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/tunnel"
	"github.com/tinfoilsh/confidential-agent-monitor/client/vm"
)

const (
	// How often the session behind the MCP listeners is checked.
	serveCheckEvery = 100 * time.Millisecond
	// A file name that stands for standard input.
	stdinFile = "-"
	// The group of a preset that names none, and where a group without a place of its own is listed.
	defaultGroup     = "api"
	otherGroupsOrder = 50
)

// The order the catalog lists its groups in.
var groupOrder = map[string]int{"api": 0, "mcp": 1, "protocol": 2, "generic": 99}

func printJSON(value []byte) error {
	text, err := jsontext.Indent(value)
	if err != nil {
		return err
	}
	fmt.Println(text)
	return nil
}

// table prints rows in columns as wide as their widest cell.
func table(rows [][]string) {
	widths := make([]int, len(rows[0]))
	for _, row := range rows {
		for i, cell := range row {
			widths[i] = max(widths[i], len([]rune(cell)))
		}
	}
	for _, row := range rows {
		var line strings.Builder
		for i, cell := range row {
			line.WriteString(cell + strings.Repeat(" ", widths[i]-len([]rune(cell))+2))
		}
		fmt.Println(strings.TrimRight(line.String(), " "))
	}
}

func (in *invocation) agentAPI() (agent.API, error) {
	client, _, err := in.client()
	return agent.API{Caller: client}, err
}

func (in *invocation) connections(asJSON bool) error {
	api, err := in.agentAPI()
	if err != nil {
		return err
	}
	listing, err := api.Connections(in.ctx)
	if err != nil {
		return err
	}
	if asJSON {
		raw := make([]json.RawMessage, len(listing.Connections))
		for i, connection := range listing.Connections {
			raw[i] = connection.Raw
		}
		value, err := json.Marshal(map[string]any{"connections": raw})
		if err != nil {
			return err
		}
		return printJSON(value)
	}
	if len(listing.Connections) == 0 {
		fmt.Println("No connections are available to this agent. Ask the owner to grant access.")
		return nil
	}
	rows := [][]string{{"KIND", "NAME", "STATE", "HOST"}}
	for _, c := range listing.Connections {
		rows = append(rows, []string{c.Kind, c.Name, c.State, c.Host})
	}
	table(rows)
	return nil
}

func (in *invocation) catalog(asJSON bool) error {
	api, err := in.agentAPI()
	if err != nil {
		return err
	}
	catalog, err := api.Catalog(in.ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(catalog.Raw)
	}
	group := func(name string) string { return cmp.Or(catalog.Presets[name].Group, defaultGroup) }
	order := func(name string) int {
		if at, known := groupOrder[group(name)]; known {
			return at
		}
		return otherGroupsOrder
	}
	names := slices.SortedFunc(maps.Keys(catalog.Presets), func(a, b string) int {
		return cmp.Or(cmp.Compare(order(a), order(b)), cmp.Compare(catalog.Presets[a].Title, catalog.Presets[b].Title), cmp.Compare(a, b))
	})
	rows := [][]string{{"GROUP", "NAME", "TITLE"}}
	for _, name := range names {
		rows = append(rows, []string{group(name), name, catalog.Presets[name].Title})
	}
	table(rows)
	return nil
}

func readFile(name string) ([]byte, error) {
	if name == stdinFile {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(name)
}

func (in *invocation) policyShow(global, asJSON bool) error {
	api, err := in.agentAPI()
	if err != nil {
		return err
	}
	policy, err := api.Policy(in.ctx, global)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(policy.Raw)
	}
	fmt.Print(policy.Source)
	return nil
}

func (in *invocation) policyStatus(id string) error {
	api, err := in.agentAPI()
	if err != nil {
		return err
	}
	status, err := api.Proposal(in.ctx, id)
	if err != nil {
		return err
	}
	return printJSON(status)
}

func (in *invocation) policyExplain(connection, action string, asJSON bool) error {
	api, err := in.agentAPI()
	if err != nil {
		return err
	}
	result, err := api.Explain(in.ctx, connection, action)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(result.Raw)
	}
	settings := result.Modes
	if len(settings) == 0 {
		settings = result.Resolved.Effects
	}
	list := func(heading string, settings map[string]agent.Setting) {
		rows := [][]string{{heading, "MODE", "SET BY"}}
		for _, name := range slices.Sorted(maps.Keys(settings)) {
			rows = append(rows, []string{name, settings[name].Mode, settings[name].From})
		}
		table(rows)
	}
	fmt.Printf("%s: level %s\n", connection, result.Resolved.Level)
	list("EFFECT", settings)
	if action == "" {
		if len(result.Resolved.Actions) > 0 {
			fmt.Println()
			list("ACTION", result.Resolved.Actions)
		}
		return nil
	}
	fmt.Printf("\n%s: %s\n", action, result.Decision.Outcome)
	for _, reason := range result.Decision.Reasons {
		fmt.Println("  " + reason)
	}
	for _, gap := range result.Decision.Gaps {
		fmt.Printf("  asks %s: %s\n", gap.ID, gap.Message)
	}
	return nil
}

// proposalOptions are the changes an identity proposes: TOML in a file, structured changes, rules, or deletions.
type proposalOptions struct {
	file, changes, rules, reason string
	minutes                      int
	deletions                    []string
}

// A tilde in a JSON Pointer must begin the escape of a tilde or of a slash.
var badPointerEscape = regexp.MustCompile(`~([^01]|$)`)

func (in *invocation) policyPropose(options proposalOptions) error {
	api, err := in.agentAPI()
	if err != nil {
		return err
	}
	body := map[string]any{"reason": options.reason}
	for _, part := range [][2]string{{"changes", options.changes}, {"rules", options.rules}} {
		form, file := part[0], part[1]
		if file == "" {
			continue
		}
		raw, err := readFile(file)
		if err != nil {
			return err
		}
		if !json.Valid(raw) {
			return fmt.Errorf("invalid structured %s JSON", form)
		}
		body[form] = json.RawMessage(raw)
	}
	if options.minutes != 0 {
		body["minutes"] = options.minutes
	}
	if options.file != "" {
		source, err := readFile(options.file)
		if err != nil {
			return err
		}
		body["source"] = string(source)
	}
	var deletions [][]string
	for _, pointer := range options.deletions {
		if !strings.HasPrefix(pointer, "/") || badPointerEscape.MatchString(pointer) {
			return errors.New("--delete requires a JSON Pointer, for example /connections/github")
		}
		parts := strings.Split(pointer[1:], "/")
		for i, part := range parts {
			parts[i] = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		}
		deletions = append(deletions, parts)
	}
	if deletions != nil {
		body["delete"] = deletions
	}
	proposal, err := json.Marshal(body)
	if err != nil {
		return err
	}
	receipt, err := api.Propose(in.ctx, proposal)
	if err != nil {
		return err
	}
	return printJSON(receipt)
}

func (in *invocation) env() error {
	api, err := in.agentAPI()
	if err != nil {
		return err
	}
	path, err := self()
	if err != nil {
		return err
	}
	exports, err := tunnel.Exports(in.ctx, api, path, os.Getenv("GIT_CONFIG_COUNT"))
	if err != nil {
		return err
	}
	fmt.Println(exports)
	return nil
}

func (in *invocation) gitCredential(args []string) error {
	return tunnel.GitCredential(args, os.Stdin, os.Stdout)
}

func (in *invocation) session() (*tunnel.Session, []string, error) {
	client, connections, err := in.client()
	if err != nil {
		return nil, nil, err
	}
	session, err := tunnel.Open(in.ctx, client)
	return session, connections, err
}

// managed runs command, or shell when there is none, with its traffic routed through one session with the Perimeter.
func (in *invocation) managed(selected, command []string, shell string) error {
	session, connections, err := in.session()
	if err != nil {
		return err
	}
	defer session.Close()
	if len(selected) > 0 {
		connections = selected
	}
	path, err := self()
	if err != nil {
		return err
	}
	env, err := session.Environment(in.ctx, connections, in.profile, path)
	if err != nil {
		return err
	}
	if len(command) == 0 {
		if command, err = session.Shell(env, shell); err != nil {
			return err
		}
	}
	return in.runChild(session.Check, command, environment(env))
}

func (in *invocation) mcp(listen string) error {
	host, port, err := tunnel.LoopbackAddress(listen)
	if err != nil {
		return err
	}
	session, _, err := in.session()
	if err != nil {
		return err
	}
	defer session.Close()
	_, tools, err := session.ServeMCP(in.ctx, host, port, os.Stderr)
	if err != nil {
		return err
	}
	if tools == 0 {
		fmt.Fprintln(os.Stderr, "perimeter: no tools are visible; check connection access and tool review in the web app")
	}
	for {
		if err := session.Check(); err != nil {
			return err
		}
		select {
		case <-in.ctx.Done():
			return in.ctx.Err()
		case <-time.After(serveCheckEvery):
		}
	}
}

func (in *invocation) network() error {
	if os.Geteuid() != 0 {
		return errors.New("system-wide routing requires root; use systemctl start perimeter-network")
	}
	session, _, err := in.session()
	if err != nil {
		return err
	}
	defer session.Close()
	command, err := session.Network(in.ctx)
	if err != nil {
		return err
	}
	// The child ends when the tunnel does, which takes the TUN down; the host's containment stays in place.
	return in.runChild(session.Check, command, os.Environ())
}

// guestAgent starts a coding agent inside a bunker, where perimeter launch runs this command.
func (in *invocation) guestAgent(name string, arguments []string, connection, via string, mcp bool) error {
	recipe, known := vm.FindAgent(name)
	if !known {
		return fmt.Errorf("unknown agent %q", name)
	}
	if len(arguments) > 0 && arguments[0] == "--" {
		arguments = arguments[1:]
	}
	path, err := self()
	if err != nil {
		return err
	}
	session, _, err := in.session()
	if err != nil {
		return err
	}
	defer session.Close()
	command, env, err := session.Agent(in.ctx, recipe, via, connection, mcp, arguments, path, os.Stderr)
	if err != nil {
		return err
	}
	return in.runChild(session.Check, command, environment(env))
}
