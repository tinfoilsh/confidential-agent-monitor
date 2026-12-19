package profile

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/state"
	"github.com/tinfoilsh/confidential-agent-monitor/client/owner"
	"github.com/tinfoilsh/confidential-agent-monitor/client/vm"
)

const (
	// The Tinfoil CLI, which opens a hosted Perimeter.
	tinfoilCommand = "tinfoil"
	sshScheme      = "ssh://"
	// An SSH public key without its comment is its type and its data.
	keyFields      = 2
	decimal        = 10
	maxPort        = 65535
	generationBits = 64
	// Where the policy keeps identities, and the fields of a connection that tell an HTTP connection's preset.
	identitiesPath = "identities"
	presetField    = "preset"
	httpKind       = "http"
)

// Owner is a profile's owner API while it is open, with the state it reported and its SSH endpoint.
type Owner struct {
	owner.API
	View     owner.View
	Endpoint string
	close    func()
}

// Close ends what Open started. A hosted Perimeter's owner API is gone after it.
func (o *Owner) Close() {
	if o.close != nil {
		o.close()
		o.close = nil
	}
}

// Local reaches the owner API of a Perimeter that is already unlocked, such as the daemon on this computer, and
// keeps nothing about it.
func Local(ctx context.Context, address, key, endpoint string) (*Owner, error) {
	caller, err := owner.WithKey(address, key)
	if err != nil {
		return nil, err
	}
	o := &Owner{API: owner.API{Caller: caller}, Endpoint: endpoint}
	o.View, err = o.API.View(ctx)
	return o, err
}

// Open reaches the owner API of the launch profile's Perimeter and pins the SSH host key it reports in root. A hosted
// Perimeter is opened by tinfoil perimeter open, a local one with key or with the key saved in root.
func Open(ctx context.Context, launch Launch, root, key string) (*Owner, error) {
	o := &Owner{close: func() {}}
	if launch.Tinfoil != "" {
		if err := o.openHosted(ctx, launch.Tinfoil); err != nil {
			o.close()
			return nil, err
		}
	} else {
		if key == "" {
			saved, err := state.Read(filepath.Join(root, ownerKeyFile))
			if err != nil {
				return nil, err
			}
			key = string(saved)
		}
		caller, err := owner.WithKey(launch.OwnerURL, key)
		if err != nil {
			return nil, err
		}
		o.API, o.Endpoint = owner.API{Caller: caller}, launch.Endpoint
		if o.View, err = unlock(ctx, o.API, root); err != nil {
			return nil, err
		}
	}
	hostKey := strings.TrimSpace(o.View.HostKey)
	if strings.Contains(hostKey, "\n") || !strings.HasPrefix(hostKey, "ssh-") && !strings.HasPrefix(hostKey, "ecdsa-") {
		o.close()
		return nil, errors.New("owner API returned an invalid SSH host key")
	}
	if err := state.Write(filepath.Join(root, hostKeyFile), []byte(hostKey+"\n")); err != nil {
		o.close()
		return nil, err
	}
	return o, nil
}

func (o *Owner) openHosted(ctx context.Context, name string) error {
	tunnel := exec.Command(tinfoilCommand, "perimeter", "open", name, "--output", "json")
	tunnel.Stderr = os.Stderr
	stdout, err := tunnel.StdoutPipe()
	if err != nil {
		return err
	}
	if err := tunnel.Start(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return errors.New("a hosted Perimeter needs the tinfoil CLI on PATH")
		}
		return err
	}
	o.close = func() {
		tunnel.Process.Signal(syscall.SIGTERM)
		tunnel.Wait()
	}
	stop := context.AfterFunc(ctx, func() { tunnel.Process.Signal(syscall.SIGTERM) })
	defer stop()
	var opened struct {
		Panel   string `json:"panel"`
		Session string `json:"session"`
		SSH     string `json:"ssh"`
	}
	line, _ := bufio.NewReader(stdout).ReadBytes('\n')
	if json.Unmarshal(line, &opened) != nil || opened.Panel == "" || opened.Session == "" || opened.SSH == "" {
		if err := context.Cause(ctx); err != nil {
			return err
		}
		return errors.New("tinfoil perimeter open reported no panel; see its output above, or update tinfoil")
	}
	caller, err := owner.WithSession(opened.Panel+"/api", opened.Session)
	if err != nil {
		return err
	}
	o.API, o.Endpoint = owner.API{Caller: caller}, opened.SSH
	o.View, err = o.API.View(ctx)
	return err
}

// unlock never accepts a state older than the newest generation this computer has seen, as the console does.
func unlock(ctx context.Context, api owner.API, root string) (owner.View, error) {
	floor := filepath.Join(root, generationFile)
	var generation uint64
	if saved, err := state.Read(floor); err == nil {
		if generation, err = strconv.ParseUint(strings.TrimSpace(string(saved)), decimal, generationBits); err != nil {
			return owner.View{}, fmt.Errorf("%s: %w", floor, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return owner.View{}, err
	}
	view, err := api.Unlock(ctx, generation)
	if err != nil {
		return view, err
	}
	return view, state.Write(floor, []byte(strconv.FormatUint(view.Generation, decimal)))
}

// Pair makes this computer one of the Perimeter's identities, with the key in directory/id and no access yet, and
// writes directory/ssh_config and directory/known_hosts to reach the Perimeter as that identity.
func Pair(ctx context.Context, o *Owner, directory string) error {
	public, err := state.Keypair(filepath.Join(directory, pairedKeyFile))
	if err != nil {
		return err
	}
	public = strings.Join(strings.Fields(public)[:keyFields], " ")
	if o.View.IdentityOf(public) == "" {
		hostname, _ := os.Hostname()
		change := owner.Change{Path: []string{identitiesPath, owner.IdentityName(hostname, public)},
			Value: map[string]any{"key": public, "connections": map[string]any{}}}
		if _, err := o.Edit(ctx, change); err != nil {
			return err
		}
	}
	host, port, err := net.SplitHostPort(o.Endpoint)
	if err != nil {
		return errors.New("the Perimeter's SSH endpoint has no port")
	}
	known := fmt.Sprintf("perimeter,*.perimeter,[%s]:%s %s\n", host, port, strings.TrimSpace(o.View.HostKey))
	if err := state.Write(filepath.Join(directory, knownHostsFile), []byte(known)); err != nil {
		return err
	}
	return state.Write(filepath.Join(directory, sshConfigFile), []byte(fmt.Sprintf(`Host perimeter
  HostName %s
  Port %s
Host *.perimeter
  ProxyJump perimeter
Host *
  User monitor
  IdentityFile %s
  IdentitiesOnly yes
  UserKnownHostsFile %s
  GlobalKnownHostsFile /dev/null
`, host, port, filepath.Join(directory, pairedKeyFile), filepath.Join(directory, knownHostsFile))))
}

// EndpointAddress resolves an SSH endpoint written HOST:PORT or [IPv6]:PORT to an address and its port.
func EndpointAddress(ctx context.Context, value string) (host string, port int, err error) {
	parsed, err := url.Parse(sshScheme + value)
	if err == nil {
		port, err = strconv.Atoi(parsed.Port())
	}
	if err != nil || port < 1 || port > maxPort || parsed.Hostname() == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", 0, errors.New("SSH endpoint must be HOST:PORT or [IPv6]:PORT")
	}
	addresses, err := net.DefaultResolver.LookupHost(ctx, parsed.Hostname())
	if err != nil {
		return "", 0, err
	}
	return addresses[0], port, nil
}

// AgentConnection picks the model connection an agent uses: the first kind it supports of which the Perimeter has
// exactly one, or the chosen one when a name is given.
func AgentConnection(view owner.View, recipe vm.Agent, chosen string) (connection, via string, err error) {
	var presets []string
	for _, v := range recipe.Via {
		presets = append(presets, v.Preset)
		var names []string
		for name, settings := range view.Config.Connections {
			var preset string
			json.Unmarshal(settings[presetField], &preset)
			// A connection's kind is its key that names a connector, such as "http".
			if _, http := settings[httpKind]; http && preset == v.Preset && (chosen == "" || chosen == name) {
				names = append(names, name)
			}
		}
		if len(names) > 1 {
			return "", "", fmt.Errorf("several %s connections exist; choose one with --connection", v.Preset)
		}
		if len(names) == 1 {
			return names[0], v.Preset, nil
		}
	}
	message := "add " + strings.Join(presets, " or ") + " connection in the Perimeter"
	if chosen != "" {
		message += fmt.Sprintf(", or choose another than %q", chosen)
	}
	return "", "", errors.New(message)
}

// Bunker is what a project's bunker directory records about its identity.
type Bunker struct {
	Name      string `json:"name"`
	Workspace string `json:"workspace"`
	Enrolled  bool   `json:"enrolled"`
	Revoked   bool   `json:"revoked"`
}

// Save writes the record to path.
func (b Bunker) Save(path string) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return state.Write(path, append(data, '\n'))
}

// Enroll gives the bunker its identity with the profile's initial access, once. An identity the owner changed or
// removed since is left as the owner made it.
func Enroll(ctx context.Context, api owner.API, bunker *Bunker, path, publicKey string, access map[string]Access) error {
	view, err := api.View(ctx)
	if err != nil {
		return err
	}
	if existing, enrolled := view.Config.Identities[bunker.Name]; enrolled {
		if !state.SameKey(existing.Key, publicKey) {
			return errors.New("this VM's Perimeter identity has a different key; refusing to replace it")
		}
		// The initial access is never replayed over permissions edited in the console.
	} else if bunker.Enrolled {
		return errors.New("this VM's Perimeter identity was revoked; destroy the VM before creating a new identity")
	} else {
		// The attempt is recorded first: when the answer is lost and the owner then revokes the identity, a later
		// launch must not restore the initial access.
		bunker.Enrolled = true
		if err := bunker.Save(path); err != nil {
			return err
		}
		change := owner.Change{Path: []string{identitiesPath, bunker.Name}, Value: map[string]any{"key": publicKey, "connections": access}}
		if _, err := api.Edit(ctx, change); err != nil {
			return err
		}
	}
	bunker.Enrolled = true
	return bunker.Save(path)
}

// Revoke removes the bunker's identity from the Perimeter, unless another key holds its name.
func Revoke(ctx context.Context, api owner.API, name, publicKey string) error {
	view, err := api.View(ctx)
	if err != nil {
		return err
	}
	existing, enrolled := view.Config.Identities[name]
	if !enrolled {
		return nil
	}
	if !state.SameKey(existing.Key, publicKey) {
		return errors.New("this VM's Perimeter identity has a different key; refusing to revoke it")
	}
	_, err = api.Edit(ctx, owner.Change{Path: []string{identitiesPath, name}, Delete: true})
	return err
}
