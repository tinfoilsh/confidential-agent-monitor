//go:build linux

package bunker

import "os"

// guestClient returns the client that runs inside a bunker: this one, since the guest is Linux on this machine's
// architecture.
func guestClient(self string) ([]byte, error) {
	return os.ReadFile(self)
}
