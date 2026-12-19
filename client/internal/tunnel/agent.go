package tunnel

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/tinfoilsh/confidential-agent-monitor/client/agent"
	"github.com/tinfoilsh/confidential-agent-monitor/client/vm"
)

const (
	mcpFile = "mcp.json"
	// mcpFilePlaceholder stands for the path of the MCP configuration in the arguments of an agent's recipe.
	mcpFilePlaceholder = "{config}"
	// tokenSlot is the credential that a model connection has when it has none named after the agent's variable.
	tokenSlot = "token"
	// localHosts keeps requests to the bunker's own listeners off the proxy.
	localHosts = "127.0.0.1,localhost,::1"
)

// Agent is the command and the environment that start a coding agent in a bunker through this session. via names
// the preset in recipe.Via of the model connection called connection. A line for each MCP connection goes to log.
func (s *Session) Agent(ctx context.Context, recipe vm.Agent, via, connection string, mcp bool, argv []string, self string, log io.Writer) (command []string, env map[string]string, err error) {
	use := slices.IndexFunc(recipe.Via, func(v vm.Via) bool { return v.Preset == via })
	if use < 0 {
		return nil, nil, fmt.Errorf("%s does not run on a %s connection", recipe.Name, via)
	}
	variable := recipe.Via[use].Key
	if env, err = s.environment(ctx, nil, "", self, log); err != nil {
		return nil, nil, err
	}
	connections := s.Connections()
	model := slices.IndexFunc(connections, func(c agent.Connection) bool { return c.Name == connection })
	if model < 0 {
		return nil, nil, fmt.Errorf("the %s connection is not accessible to this bunker; grant it access in the Perimeter", connection)
	}
	if connections[model].State != agent.StateReady {
		return nil, nil, errors.New("the model connection is not ready; check its access and status in the Perimeter")
	}
	values := connections[model].Placeholders
	key := cmp.Or(values[variable], values[tokenSlot])
	if key == "" && len(values) == 1 {
		for _, only := range values {
			key = only
		}
	}
	if key == "" {
		return nil, nil, fmt.Errorf("model connection needs a token or %s credential slot", variable)
	}
	for _, name := range recipe.Unset {
		delete(env, name)
	}
	maps.Copy(env, recipe.Env)
	env[variable] = key
	command = slices.Concat(recipe.Command, recipe.Via[use].Args)
	if mcp {
		servers, tools, err := s.ServeMCP(ctx, loopback, anyPort, log)
		if err != nil {
			return nil, nil, err
		}
		if tools == 0 {
			return nil, nil, errors.New("no MCP tools are available; review connection access and tools in the Perimeter")
		}
		config, err := json.Marshal(map[string]any{"mcpServers": servers})
		if err != nil {
			return nil, nil, err
		}
		file := filepath.Join(s.directory, mcpFile)
		if err := os.WriteFile(file, config, privateFile); err != nil {
			return nil, nil, err
		}
		// Through the proxy, the Perimeter would be asked to connect to its own loopback.
		for _, name := range noProxyVariables {
			env[name] = localHosts
		}
		for _, part := range recipe.MCP {
			command = append(command, strings.ReplaceAll(part, mcpFilePlaceholder, file))
		}
	}
	if len(argv) > 0 && argv[0] == endOfOptions {
		argv = argv[1:]
	}
	return append(command, argv...), env, nil
}
