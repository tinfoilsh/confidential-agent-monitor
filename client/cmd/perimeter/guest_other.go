//go:build !linux

package main

import (
	"os"

	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/guest"
)

const guestCommand = "_guest"

func (in *invocation) guest(args []string) error {
	in.status = guest.Main(args, os.Environ(), make(chan os.Signal))
	return nil
}
