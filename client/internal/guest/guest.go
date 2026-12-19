//go:build linux

// Package guest is a bunker's init, which the client runs inside the guest as the hidden command perimeter _guest
// KIND. Only management and the Perimeter link are exposed.
package guest

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// system is the guest as its init uses it: the environment its commands get, and whether it runs as root and so sets
// the agent up as another user.
type system struct {
	env  []string
	root bool
}

// Main is the guest's init: args is its kind, vm, container, publish or process, and for process the command to run.
// signals delivers SIGINT, SIGTERM and SIGPWR. It returns the exit status, and does not return for vm and publish.
func Main(args []string, env []string, signals <-chan os.Signal) int {
	s := system{env: env, root: os.Getuid() == rootID}
	// The kernel starts init without PATH.
	if !slices.ContainsFunc(env, func(entry string) bool { return strings.HasPrefix(entry, pathPrefix) }) {
		s.env = append(slices.Clone(env), pathPrefix+defaultPath)
	}
	kind, command := "", args
	if len(args) > 0 {
		kind, command = args[0], args[1:]
	}
	var err error
	status := 0
	switch kind {
	case publishKind:
		again(s.publish)
	case processKind:
		status, err = s.process(command, signals)
	case containerKind:
		err = s.prepare()
	case vmKind:
		err = s.machine(signals)
	default:
		err = fmt.Errorf("unknown bunker init %q; it is vm, container, publish or process", kind)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, messagePrefix, err)
		return failureStatus
	}
	return status
}

// again runs attempt each time it has ended, after a pause.
func again(attempt func()) {
	for {
		attempt()
		time.Sleep(retryDelay)
	}
}

// find resolves a command in the PATH of the init's environment, never from a relative directory.
func (s system) find(name string) (string, error) {
	if strings.ContainsRune(name, filepath.Separator) {
		return exec.LookPath(name)
	}
	for _, entry := range slices.Backward(s.env) {
		path, set := strings.CutPrefix(entry, pathPrefix)
		if !set {
			continue
		}
		for _, directory := range filepath.SplitList(path) {
			if !filepath.IsAbs(directory) {
				continue
			}
			if found, err := exec.LookPath(filepath.Join(directory, name)); err == nil {
				return found, nil
			}
		}
		break
	}
	return "", &exec.Error{Name: name, Err: exec.ErrNotFound}
}

func (s system) command(argv ...string) *exec.Cmd {
	path, err := s.find(argv[0])
	if err != nil {
		path = argv[0]
	}
	command := exec.Command(path, argv[1:]...)
	command.Args[0], command.Err, command.Env = argv[0], err, s.env
	return command
}

// run runs a command that must succeed, showing what it prints.
func (s system) run(argv ...string) error {
	command := s.command(argv...)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("%s: %w", argv[0], err)
	}
	return nil
}

// copy replaces destination with a copy of source that has mode, owned by the agent when agent is set.
func (s system) copy(source, destination string, mode fs.FileMode, agent bool) error {
	if err := os.MkdirAll(filepath.Dir(destination), publicDirectory); err != nil {
		return err
	}
	if err := os.Remove(destination); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	// The agent may own the directory: the file must be the one made here, not one it put in the way.
	output, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err = io.Copy(output, input); err == nil {
		err = output.Chmod(mode)
	}
	if err == nil && agent && s.root {
		err = output.Chown(agentID, agentID)
	}
	if closing := output.Close(); err == nil {
		err = closing
	}
	return err
}

func sameContent(first, second string) bool {
	var sums [][]byte
	for _, name := range []string{first, second} {
		file, err := os.Open(name)
		if err != nil {
			return false
		}
		defer file.Close()
		sum := sha256.New()
		if _, err := io.Copy(sum, file); err != nil {
			return false
		}
		sums = append(sums, sum.Sum(nil))
	}
	return slices.Equal(sums[0], sums[1])
}

// setup installs what the seed carries: the client, the bunker's identity and link configuration, and the project
// when the workspace has none yet.
func (s system) setup(seed string) error {
	for _, directory := range []string{filepath.Dir(client), workspace, filepath.Dir(workspaceMarker)} {
		if err := os.MkdirAll(directory, publicDirectory); err != nil {
			return err
		}
	}
	for _, directory := range []string{agentSSH, filepath.Dir(configDirectory), configDirectory} {
		if err := os.MkdirAll(directory, privateDirectory); err != nil {
			return err
		}
		if s.root {
			if err := os.Chown(directory, agentID, agentID); err != nil {
				return err
			}
		}
	}
	if carried := filepath.Join(seed, seedClient); !sameContent(carried, client) {
		if err := s.copy(carried, client, publicProgram, false); err != nil {
			return err
		}
	}
	for _, name := range []string{seedIdentity, seedKnownHosts, seedSSHConfig} {
		if err := s.copy(filepath.Join(seed, name), filepath.Join(configDirectory, name), privateFile, true); err != nil {
			return err
		}
	}
	if _, err := os.Stat(workspaceMarker); err == nil {
		return nil
	}
	if err := s.run(tarProgram, "-xf", filepath.Join(seed, seedWorkspace), "-C", workspace, "--no-same-owner"); err != nil {
		return err
	}
	if s.root {
		if err := s.run(chownProgram, "-R", fmt.Sprintf("%d:%d", agentID, agentID), workspace); err != nil {
			return err
		}
	}
	marker, err := os.OpenFile(workspaceMarker, os.O_WRONLY|os.O_CREATE, publicFile)
	if err != nil {
		return err
	}
	marker.Close()
	unix.Sync()
	return nil
}

// prepare is the setup of a guest with an sshd: its host key, and the key that the host's client logs in with.
func (s system) prepare() error {
	if err := os.MkdirAll(filepath.Dir(sshdHostKey), publicDirectory); err != nil {
		return err
	}
	if err := s.copy(filepath.Join(guestSeed, seedAuthorizedKeys), authorizedKeys, privateFile, true); err != nil {
		return err
	}
	if err := s.copy(filepath.Join(guestSeed, seedHostKey), sshdHostKey, privateFile, false); err != nil {
		return err
	}
	return s.setup(guestSeed)
}

// publish holds the route that publishes this bunker's wildcard listeners until the Perimeter link drops. Each
// reconnection of the link republishes them.
func (s system) publish() {
	command := s.command(sshProgram, "-F", sshConfig, "-NT", routeHost)
	command.Stdout = os.Stdout
	if s.root {
		command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: agentID, Gid: agentID}}
	}
	// A machine's init reaps every child and may take this one's status first; either way the command has ended.
	command.Run()
}

// process is the init of a bubblewrap sandbox: it runs one command, with the Perimeter link when the host serves one,
// and returns the command's exit status.
func (s system) process(argv []string, signals <-chan os.Signal) (int, error) {
	if len(argv) == 0 {
		return 0, errors.New("the process init needs a command to run")
	}
	if err := s.setup(hostSeed); err != nil {
		return 0, err
	}
	if _, err := os.Stat(hostLink); err == nil {
		listener, err := net.Listen("tcp4", net.JoinHostPort(loopback, strconv.Itoa(linkPort)))
		if err != nil {
			return 0, err
		}
		go serve(maxConnections, func() (stream, error) { return accepted(listener.Accept()) }, dial("unix", hostLink))
		go again(s.publish)
	}
	return s.foreground(argv, signals)
}

// foreground runs a command to its end and returns its exit status as a shell reports it. SIGTERM from signals is
// passed on to the command.
func (s system) foreground(argv []string, signals <-chan os.Signal) (int, error) {
	command := s.command(argv...)
	command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
	// The terminal's foreground group lies outside this PID namespace, where the command cannot see it. The command gets
	// a group of its own, which is the terminal's foreground group before the command starts.
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Foreground: term.IsTerminal(syscall.Stdin), Ctty: syscall.Stdin}
	if err := command.Start(); err != nil {
		return 0, err
	}
	exited := make(chan struct{})
	go func() {
		command.Wait()
		close(exited)
	}()
	for {
		select {
		case <-exited:
			if command.ProcessState == nil {
				return 0, errors.New("the command's exit status was lost")
			}
			if status := command.ProcessState.Sys().(syscall.WaitStatus); status.Signaled() {
				return signalStatus + int(status.Signal()), nil
			}
			return command.ProcessState.ExitCode(), nil
		case received, open := <-signals:
			switch number, _ := received.(syscall.Signal); {
			case !open:
				signals = nil
			case number == syscall.SIGTERM:
				command.Process.Signal(syscall.SIGTERM)
			default:
				// Any other signal ends the init as if it had not been caught, and the sandbox with it.
				return signalStatus + int(number), nil
			}
		}
	}
}
