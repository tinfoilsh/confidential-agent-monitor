package bunker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/state"
	"github.com/tinfoilsh/confidential-agent-monitor/client/vm"
)

const (
	haltTimeout  = 10 * time.Second
	haltCommand  = "sudo kill -TERM 1"
	vfkitCmdline = "console=hvc0 root=/dev/vda ro init=" + guestInit + " panic=1"
	// vfkit requires an initrd; this empty newc archive leaves the kernel to mount root=.
	emptyInitrd = "070701" + "00000000" + "00000000" + "00000000" + "00000000" + "00000001" +
		"00000000" + "00000000" + "00000000" + "00000000" + "00000000" + "00000000" +
		"0000000B" + "00000000" + "TRAILER!!!\x00\x00\x00\x00"
)

// vfkit is a Virtualization.framework machine with no NIC; vfkit exposes the guest's sshd vsock port as a host Unix
// socket.
type vfkit struct{ guest }

func openVfkit(b *Bunker) backend {
	return &vfkit{guest{b, []string{netcatProgram, "-U", filepath.Join(b.runtime, vsockSocket)}}}
}

func preflightVfkit(_ context.Context, h host, _ string) error {
	if runtime.GOOS != darwin || arch() != unameARM {
		return errors.New("vfkit bunkers require an Apple silicon Mac")
	}
	return h.require(mke2fsProgram, netcatProgram)
}

// arguments describes the guest to vfkit: its boot, the shared image, the bunker's own disk, the seed, the vsock
// device and the console.
func (v *vfkit) arguments(kernel, image string) []string {
	b := v.bunker
	arguments := []string{"--cpus", strconv.Itoa(b.settings.CPUs), "--memory", strconv.Itoa(b.settings.Memory),
		"--bootloader", "linux,kernel=" + kernel + ",initrd=" + filepath.Join(b.runtime, initrdFile) + `,cmdline="` + vfkitCmdline + `"`}
	for _, disk := range []string{image + ",readonly", filepath.Join(b.directory, stateDiskFile), filepath.Join(b.runtime, seedDiskFile) + ",readonly"} {
		arguments = append(arguments, "--device", "virtio-blk,path="+disk)
	}
	return append(arguments, "--device", "virtio-vsock,port="+strconv.Itoa(sshPort)+",socketURL="+filepath.Join(b.runtime, vsockSocket)+",connect",
		"--device", "virtio-serial,logFilePath="+filepath.Join(b.directory, consoleLogFile))
}

func (v *vfkit) boot(ctx context.Context) error {
	b := v.bunker
	pinned, err := pinnedKernel()
	if err != nil {
		return err
	}
	if err := b.host.prepareDisk(ctx, b.directory, b.settings.disk()); err != nil {
		return err
	}
	if err := b.host.ext4(ctx, filepath.Join(b.runtime, seedDirectory), filepath.Join(b.runtime, seedDiskFile)); err != nil {
		return err
	}
	if err := state.Write(filepath.Join(b.runtime, initrdFile), []byte(emptyInitrd)); err != nil {
		return err
	}
	binary, err := b.host.fetch(ctx, vm.Assets().Vfkit)
	if err != nil {
		return err
	}
	if err := os.Chmod(binary, privateProgram); err != nil {
		return err
	}
	image, err := b.host.imageDisk(ctx)
	if err != nil {
		return err
	}
	kernel, err := b.host.fetch(ctx, pinned)
	if err != nil {
		return err
	}
	// The hypervisor inherits the run lock, so that the next launch waits for it to end.
	b.process, err = b.host.spawn(append([]string{binary}, v.arguments(kernel, image)...), false, b.running)
	return err
}

// halt ends the guest's init, which shuts down on SIGTERM but has no power button handler.
func (v *vfkit) halt() {
	v.bunker.host.execute(context.Background(), haltTimeout, nil, append(v.ssh(), guestLogin, haltCommand)...)
}
