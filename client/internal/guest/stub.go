//go:build !linux

// Package guest is a bunker's init, which runs only in a Linux guest.
package guest

import (
	"fmt"
	"os"
)

// Main reports that this system cannot be a bunker's guest: the client's hidden command perimeter _guest runs only in
// one.
func Main(args []string, env []string, signals <-chan os.Signal) int {
	fmt.Fprintln(os.Stderr, "perimeter: a bunker's init runs only on Linux")
	return 1
}
