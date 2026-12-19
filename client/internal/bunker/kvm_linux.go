//go:build linux

package bunker

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

const (
	kvmGetAPIVersion = 0xAE00
	kvmAPIVersion    = 12
)

// checkKVM verifies that this user can run virtual machines with the KVM that Firecracker supports.
func checkKVM() error {
	denied := errors.New("Firecracker bunkers need read/write access to /dev/kvm")
	kvm, err := os.OpenFile(kvmDevice, os.O_RDWR, 0)
	if err != nil {
		return denied
	}
	defer kvm.Close()
	version, err := unix.IoctlRetInt(int(kvm.Fd()), kvmGetAPIVersion)
	if err != nil {
		return denied
	}
	if version != kvmAPIVersion {
		return errors.New("unsupported KVM API version")
	}
	return nil
}
