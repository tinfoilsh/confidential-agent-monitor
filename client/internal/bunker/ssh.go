package bunker

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	masterTimeout = 15 * time.Second
	// How long ssh waits to connect, and how often and how many times it asks a silent guest whether it is alive.
	sshConnectSeconds = 5
	sshAliveSeconds   = 10
	sshAliveCount     = 3
)

// guest is a bunker reached through its sshd. The master connection carries the Perimeter link as a remote forward.
type guest struct {
	bunker *Bunker
	// transport is the host command whose input and output are a connection to the guest's sshd.
	transport []string
}

// ssh is an SSH client command that can reach only this guest, with the key and host key of this bunker and nothing
// from the user's configuration or agent.
func (g *guest) ssh() []string {
	b := g.bunker
	// ssh expands percent signs in a proxy command, and splits the list of known hosts files at spaces unless quoted.
	transport := strings.ReplaceAll(shellJoin(g.transport), "%", "%%")
	knownHosts := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(filepath.Join(b.directory, knownHostsFile))
	return []string{sshProgram, "-F", os.DevNull, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
		"-o", "IdentityAgent=none", "-o", "ForwardAgent=no",
		"-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=" + os.DevNull,
		"-o", `UserKnownHostsFile="` + knownHosts + `"`,
		"-o", "HostKeyAlias=" + guestAlias, "-o", "ConnectTimeout=" + strconv.Itoa(sshConnectSeconds), "-o", "LogLevel=ERROR",
		"-o", "ServerAliveInterval=" + strconv.Itoa(sshAliveSeconds), "-o", "ServerAliveCountMax=" + strconv.Itoa(sshAliveCount),
		"-o", "ProxyCommand=" + transport, "-S", filepath.Join(b.runtime, sshControlFile), "-i", filepath.Join(b.directory, adminKeyFile)}
}

// master is the command that opens the master connection, and with it the guest's Perimeter link when the bunker has
// one.
func (g *guest) master() []string {
	master := append(g.ssh(), "-M", "-fN")
	if endpoint := g.bunker.endpoint; endpoint != nil {
		// -f returns only once the guest listens on LinkPort.
		master = append(master, "-o", "ExitOnForwardFailure=yes", "-R",
			net.JoinHostPort(loopback, strconv.Itoa(LinkPort))+":"+net.JoinHostPort(endpoint.Host, strconv.Itoa(endpoint.Port)))
	}
	return append(master, guestLogin)
}

// ready opens the master connection, trying until the guest's sshd answers.
func (g *guest) ready(ctx context.Context) error {
	b := g.bunker
	master := g.master()
	path := filepath.Join(b.runtime, sshLogFile)
	log, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, privateFile)
	if err != nil {
		return err
	}
	defer log.Close()
	for deadline := time.Now().Add(readyTimeout); time.Now().Before(deadline); {
		if err := b.Check(); err != nil {
			return err
		}
		attempt, cancel := context.WithTimeout(ctx, masterTimeout)
		command := b.host.command(attempt, master)
		command.Stderr = log
		err := command.Run()
		cancel()
		if err == nil {
			return nil
		}
		if !sleep(ctx, readyPoll) {
			return context.Cause(ctx)
		}
	}
	failures, _ := os.ReadFile(path)
	return errors.New("bunker start timed out; disk retained. Log: " + text(slices.Concat(b.bootLog(), tail(failures, errorTail))))
}

func (g *guest) exec(argv []string, tty bool) []string {
	command := append(g.ssh(), "-o", "ClearAllForwardings=yes")
	if tty {
		command = append(command, "-t")
	}
	return append(command, guestLogin, workspaceCommand+shellJoin(argv))
}
