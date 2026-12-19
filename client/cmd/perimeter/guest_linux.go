package main

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/guest"
)

// The command that is the init of a bunker's guest.
const guestCommand = "_guest"

// guest runs the guest's init, which stops on the signals a host or hypervisor sends to shut it down.
func (in *invocation) guest(args []string) error {
	signals := make(chan os.Signal, signalBuffer)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGPWR)
	in.status = guest.Main(args, os.Environ(), signals)
	return nil
}
