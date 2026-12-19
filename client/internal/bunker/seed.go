package bunker

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/state"
	"github.com/tinfoilsh/confidential-agent-monitor/client/vm"
)

const (
	seedTimeout = 300 * time.Second
	// These mirror routes.bootstrapUser and the Perimeter's wildcard route forward.
	routeUser       = "sandbox-v2:"
	wildcardForward = "127.0.0.1:1080"
	wildcardOpen    = "127.0.0.2:*"
	// The guest's SSH configuration: how it reaches the Perimeter through its link, and the route that publishes its
	// wildcard listeners.
	linkConfig = `Host ` + routeHost + `
  User %s%s
  RemoteForward ` + wildcardForward + `
  PermitRemoteOpen ` + wildcardOpen + `
  ExitOnForwardFailure yes
Host ` + perimeterHost + ` ` + routeHost + `
  HostName ` + loopback + `
  Port %d
  User ` + perimeterUser + `
  HostKeyAlias ` + perimeterAlias + `
  StrictHostKeyChecking yes
  IdentitiesOnly yes
  IdentityAgent none
  ForwardAgent no
  ProxyCommand none
  IdentityFile ` + guestIdentity + `
  UserKnownHostsFile ` + guestKnownHosts + `
  GlobalKnownHostsFile ` + guestNull + `
`

	// What of a project stays on the host besides what Git ignores: secrets and installed packages.
	workspaceExcludes = ".env .env.* node_modules .venv"
	gitDirectory      = ".git"
	wholeDirectory    = "."
	listSeparator     = "\x00"
	// git check-ignore exits with this status for a path that no rule ignores, inside a work tree.
	notIgnored = 1
)

// writeSeed fills the directory seed with what the guest's init installs: both ends' keys, the bunker's identity and
// link configuration, the client, and the project when fresh says that the bunker has none yet.
func (b *Bunker) writeSeed(ctx context.Context, seed string, fresh bool) error {
	admin, err := state.Keypair(filepath.Join(b.directory, adminKeyFile))
	if err != nil {
		return err
	}
	hostKey, err := state.Keypair(filepath.Join(b.directory, hostKeyFile))
	if err != nil {
		return err
	}
	if err := state.Write(filepath.Join(b.directory, knownHostsFile), []byte(guestAlias+" "+hostKey+"\n")); err != nil {
		return err
	}
	if err := os.Mkdir(seed, privateDirectory); err != nil {
		return err
	}
	guestKey, err := os.ReadFile(filepath.Join(b.directory, hostKeyFile))
	if err != nil {
		return err
	}
	identity, err := os.ReadFile(filepath.Join(b.directory, identityFile))
	if err != nil {
		return err
	}
	perimeterKey, err := os.ReadFile(filepath.Join(b.settings.Root, hostKeyFile))
	if err != nil {
		return err
	}
	client, err := guestClient(b.self)
	if err != nil {
		return err
	}
	for name, data := range map[string][]byte{
		seedAuthorizedKeys: []byte(admin + "\n"),
		seedHostKey:        guestKey,
		seedIdentity:       identity,
		seedKnownHosts:     slices.Concat([]byte(perimeterAlias+" "), bytes.TrimSpace(perimeterKey), []byte("\n")),
		seedClient:         client,
		// The client names each bunker's directory after its identity.
		seedSSHConfig: fmt.Appendf(nil, linkConfig, routeUser, filepath.Base(b.directory), LinkPort),
		seedShim:      vm.GuestShim,
	} {
		if err := state.Write(filepath.Join(seed, name), data); err != nil {
			return err
		}
	}
	return b.archiveWorkspace(ctx, filepath.Join(seed, seedWorkspace), fresh)
}

// archiveWorkspace writes the project for the guest to unpack: all of it when fresh, and nothing otherwise.
func (b *Bunker) archiveWorkspace(ctx context.Context, path string, fresh bool) error {
	empty, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, privateFile)
	if err != nil {
		return err
	}
	err = tar.NewWriter(empty).Close()
	if closing := empty.Close(); err == nil {
		err = closing
	}
	if err != nil || !fresh {
		return err
	}
	files := []string{wholeDirectory}
	git := []string{gitProgram, "-C", b.workspace}
	if _, err := b.host.find(gitProgram); err == nil {
		ignored, err := b.host.execute(ctx, seedTimeout, nil, slices.Concat(git, []string{"check-ignore", "-q", wholeDirectory})...)
		if err != nil {
			return err
		}
		if ignored.status == notIgnored {
			listing, err := b.host.run(ctx, seedTimeout, nil, slices.Concat(git, []string{"ls-files", "-z", "--cached", "--others", "--exclude-standard"})...)
			if err != nil {
				return err
			}
			files = nil
			for name := range strings.SplitSeq(string(listing), listSeparator) {
				if name == "" {
					continue
				}
				if _, err := os.Lstat(filepath.Join(b.workspace, name)); err == nil {
					files = append(files, name)
				}
			}
			if _, err := os.Stat(filepath.Join(b.workspace, gitDirectory)); err == nil {
				files = append(files, gitDirectory)
			}
		}
	}
	// GNU tar preserves symlinks without following them. Project files are data only; nothing from the project runs on
	// the host.
	command := []string{b.host.tar(), "-cf", path, "-C", b.workspace, "--exclude-vcs-ignores"}
	for _, excluded := range strings.Fields(workspaceExcludes) {
		command = append(command, "--exclude="+excluded)
	}
	_, err = b.host.run(ctx, seedTimeout, strings.NewReader(strings.Join(files, listSeparator)), append(command, "--null", "-T", "-")...)
	return err
}
