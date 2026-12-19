package main

import (
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

const (
	// How often a running child's tunnel or bunker is checked.
	checkEvery = 50 * time.Millisecond
	// How long a child that was sent a signal may take to end before the client stops waiting for it.
	stopWait = 2 * time.Second
	// How long a child's process group may take to end after its hangup.
	hangupWait = time.Second
)

// The variables of this process that a command which only starts a bunker needs, besides those named LC_.
var hostVariables = []string{"PATH", "HOME", "USER", "LOGNAME", "LANG", "TERM", "TMPDIR", "TZ", "XDG_RUNTIME_DIR"}

func hostEnvironment() []string {
	var kept []string
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		for _, wanted := range hostVariables {
			if name == wanted {
				kept = append(kept, entry)
			}
		}
		if strings.HasPrefix(name, "LC_") {
			kept = append(kept, entry)
		}
	}
	return kept
}

func environment(values map[string]string) []string {
	env := make([]string, 0, len(values))
	for name, value := range values {
		env = append(env, name+"="+value)
	}
	return env
}

// runChild runs argv in its own process group, in the terminal's foreground when there is one, and keeps its exit
// status. The client's signals go to the child's group. It ends early when check fails.
func (in *invocation) runChild(check func() error, argv, env []string) error {
	terminal := term.IsTerminal(int(os.Stdin.Fd()))
	child := exec.Command(argv[0], argv[1:]...)
	child.Stdin, child.Stdout, child.Stderr, child.Env = os.Stdin, os.Stdout, os.Stderr, env
	// The group is in the foreground before the child runs, so it never stops on reading the terminal.
	child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Foreground: terminal}
	parentGroup := 0
	if terminal {
		parentGroup, _ = unix.IoctlGetInt(int(os.Stdin.Fd()), unix.TIOCGPGRP)
	}
	received := make(chan os.Signal, signalBuffer)
	defer in.signalsTo(received)()
	if err := child.Start(); err != nil {
		return err
	}
	group := child.Process.Pid
	done := make(chan struct{})
	go func() { child.Wait(); close(done) }()
	defer func() {
		// SIGHUP asks an interactive shell to close the jobs in their own process groups.
		syscall.Kill(-group, syscall.SIGHUP)
		select {
		case <-done:
		case <-time.After(hangupWait):
			syscall.Kill(-group, syscall.SIGKILL)
			<-done
		}
		syscall.Kill(-group, syscall.SIGKILL)
		if parentGroup > 0 {
			// Taking the terminal back from a background group raises SIGTTOU unless it is ignored.
			signal.Ignore(syscall.SIGTTOU)
			unix.IoctlSetPointerInt(int(os.Stdin.Fd()), unix.TIOCSPGRP, parentGroup)
			signal.Reset(syscall.SIGTTOU)
		}
	}()
	var stopped time.Time
	var stopSignal syscall.Signal
	ticker := time.NewTicker(checkEvery)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			status := child.ProcessState.Sys().(syscall.WaitStatus)
			if in.status = status.ExitStatus(); status.Signaled() {
				in.status = signalStatus + int(status.Signal())
			}
			return nil
		case sent := <-received:
			if stopped.IsZero() {
				stopped, stopSignal = time.Now(), sent.(syscall.Signal)
			}
			syscall.Kill(-group, sent.(syscall.Signal))
		case <-ticker.C:
			if err := check(); err != nil {
				return err
			}
			if !stopped.IsZero() && time.Since(stopped) > stopWait {
				in.status = signalStatus + int(stopSignal)
				return nil
			}
		}
	}
}
