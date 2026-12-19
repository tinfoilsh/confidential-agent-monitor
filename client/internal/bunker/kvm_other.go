//go:build !linux

package bunker

import "errors"

func checkKVM() error {
	return errors.New("Firecracker bunkers require x86_64 Linux")
}
