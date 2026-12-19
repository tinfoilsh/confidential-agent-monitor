// The perimeter command is the Perimeter's client: an agent or a trusted device uses its connections with it, and
// its owner sets up bunkers and answers requests.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/client/activity"
	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/profile"
	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/tunnel"
)

// version is set when a release is built.
var version = "dev"

const (
	failureStatus = 1
	usageStatus   = 2
	// A command ended by a signal exits with this plus the signal's number, as a shell reports it.
	signalStatus = 128

	defaultSSHHost    = "perimeter"
	sshHostVariable   = "MONITOR_SSH_HOST"
	sshConfigVariable = "MONITOR_SSH_CONFIG"
	signalBuffer      = 8
	// install.sh --daemon pairs this computer with the local Perimeter here.
	daemonSSHConfig = ".local/share/perimeter/server/ssh_config"
	pairedSSHConfig = "launch/default/ssh_config"
)

// invocation is one run of the client: its global options, the signals that end it and its exit status.
type invocation struct {
	ctx          context.Context
	end          context.CancelCauseFunc
	command      string
	sshHost      string
	sshConfig    string
	profile      string
	clientConfig string
	timeout      time.Duration
	// started is set once the command line was understood.
	started bool
	status  int

	mu      sync.Mutex
	forward chan<- os.Signal
}

// interrupted is the cause a signal ends the invocation's context with.
type interrupted struct{ signal syscall.Signal }

func (i interrupted) Error() string { return "interrupted by " + i.signal.String() }

// watchSignals passes SIGINT, SIGTERM and SIGHUP to the child a command runs, or without one ends the command.
func (in *invocation) watchSignals() {
	incoming := make(chan os.Signal, signalBuffer)
	signal.Notify(incoming, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for received := range incoming {
			in.mu.Lock()
			forward := in.forward
			in.mu.Unlock()
			if forward == nil {
				in.end(interrupted{received.(syscall.Signal)})
				continue
			}
			select {
			case forward <- received:
			default:
			}
		}
	}()
}

// signalsTo sends the signals to child until the returned function is called.
func (in *invocation) signalsTo(child chan<- os.Signal) (restore func()) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.forward = child
	return func() {
		in.mu.Lock()
		defer in.mu.Unlock()
		in.forward = nil
	}
}

// self is this executable, for the helpers and transports that run it again.
func self() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(path)
}

// client is how a command reaches the Perimeter: the SSH alias that a flag, a profile or the environment names, and
// for the default alias the configuration that pairing this computer wrote.
func (in *invocation) client() (*tunnel.Client, []string, error) {
	host, config := in.sshHost, in.sshConfig
	var connections []string
	if in.profile != "" {
		saved, err := profile.LoadClient(in.clientConfig, in.profile)
		if err != nil {
			return nil, nil, err
		}
		if host == "" {
			if host = saved.SSHHost; host == "" {
				host = defaultSSHHost
			}
		}
		if config == "" {
			config = saved.SSHConfig
		}
		connections = saved.Connections
	}
	if host == "" {
		if host = os.Getenv(sshHostVariable); host == "" {
			host = defaultSSHHost
		}
	}
	if config == "" {
		config = os.Getenv(sshConfigVariable)
	}
	if config == "" && host == defaultSSHHost {
		home, _ := os.UserHomeDir()
		paired := filepath.Join(filepath.Dir(profile.Expand(in.clientConfig)), pairedSSHConfig)
		for _, candidate := range []string{paired, filepath.Join(home, daemonSSHConfig)} {
			if exists(candidate) {
				config = candidate
				break
			}
		}
	}
	if config != "" {
		config = profile.Expand(config)
	}
	return &tunnel.Client{SSHHost: host, SSHConfig: config, Timeout: in.timeout, Env: os.Environ()}, connections, nil
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	ctx, end := context.WithCancelCause(context.Background())
	in := &invocation{ctx: ctx, end: end}
	root := newRoot(in)
	root.SetArgs(args)
	err := root.Execute()
	var stopped interrupted
	switch {
	case errors.As(context.Cause(ctx), &stopped):
		return signalStatus + int(stopped.signal)
	case errors.Is(err, activity.ErrInterrupted):
		return signalStatus + int(syscall.SIGINT)
	case err != nil && (!in.started || errors.As(err, new(usageError))):
		fmt.Fprintln(os.Stderr, "perimeter: error:", err)
		return usageStatus
	case err != nil:
		fmt.Fprintln(os.Stderr, "perimeter:", err)
		return failureStatus
	}
	return in.status
}
