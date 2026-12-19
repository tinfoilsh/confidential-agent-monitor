package bunker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/state"
	"github.com/tinfoilsh/confidential-agent-monitor/client/vm"
)

const (
	versionTimeout = 15 * time.Second
	apiTimeout     = 2 * time.Second
	kvmDevice      = "/dev/kvm"
	// The guest's vsock address.
	guestCID = 3
	// What the sandbox shows Firecracker, and where.
	sandboxPath    = "/usr/bin:/bin"
	sandboxBinary  = "/firecracker"
	sandboxKernel  = "/kernel"
	sandboxImage   = "/image.ext4"
	sandboxState   = "/state.ext4"
	sandboxSeed    = "/seed.ext4"
	sandboxRuntime = "/run/monitor"
	// i8042.nopnp would hide the keyboard that SendCtrlAltDel needs.
	firecrackerBootArgs = "console=ttyS0 reboot=k panic=1 pci=off i8042.noaux i8042.nomux i8042.dumbkbd root=/dev/vda ro init=" + guestInit
	writebackCache      = "Writeback"
	imageDrive          = "image"
	stateDrive          = "state"
	seedDrive           = "seed"
	// Firecracker's API call that presses Ctrl+Alt+Del in the guest.
	actionsAddress    = "http://localhost/actions"
	ctrlAltDel        = `{"action_type": "SendCtrlAltDel"}`
	contentTypeHeader = "Content-Type"
	jsonContent       = "application/json"
)

// machine is Firecracker's configuration of a guest.
type machine struct {
	Boot struct {
		Kernel string `json:"kernel_image_path"`
		Args   string `json:"boot_args"`
	} `json:"boot-source"`
	Drives []drive `json:"drives"`
	Config struct {
		CPUs   int `json:"vcpu_count"`
		Memory int `json:"mem_size_mib"`
	} `json:"machine-config"`
	// Network stays empty: the guest has no interface.
	Network []struct{} `json:"network-interfaces"`
	Vsock   struct {
		CID    int    `json:"guest_cid"`
		Socket string `json:"uds_path"`
	} `json:"vsock"`
}

type drive struct {
	ID       string `json:"drive_id"`
	Path     string `json:"path_on_host"`
	Root     bool   `json:"is_root_device"`
	ReadOnly bool   `json:"is_read_only"`
	Cache    string `json:"cache_type,omitempty"`
}

// firecracker is a virtual machine with no NIC and no shared host directories; the guest's sshd is reached over
// Firecracker's vsock socket.
type firecracker struct{ guest }

func openFirecracker(b *Bunker) backend {
	return &firecracker{guest{b, []string{b.self, connectCommand, filepath.Join(b.runtime, vsockSocket)}}}
}

// sandbox is the command that runs the Firecracker binary seeing nothing of the host but KVM and the given mounts.
func (h host) sandbox(binary string, mounts ...string) ([]string, error) {
	bwrap, err := h.find(bwrapProgram)
	if err != nil {
		return nil, errors.New("install bubblewrap (bwrap) to isolate the Firecracker process")
	}
	command := []string{bwrap, "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
		"--clearenv", "--setenv", pathVariable, sandboxPath, "--proc", guestProc, "--dev", guestDev,
		"--dev-bind", kvmDevice, kvmDevice, "--ro-bind", binary, sandboxBinary}
	return append(append(command, mounts...), "--", sandboxBinary), nil
}

func preflightFirecracker(ctx context.Context, h host, _ string) error {
	if runtime.GOOS != linux || arch() != unameIntel {
		return errors.New("Firecracker bunkers require x86_64 Linux")
	}
	if err := h.require(bwrapProgram, mke2fsProgram); err != nil {
		return err
	}
	if err := checkKVM(); err != nil {
		return err
	}
	binary, err := h.derived(ctx, vm.Assets().Firecracker, binarySuffix, extractFirecracker)
	if err != nil {
		return err
	}
	command, err := h.sandbox(binary)
	if err != nil {
		return err
	}
	version, err := h.execute(ctx, versionTimeout, nil, append(command, "--version")...)
	if err != nil {
		return err
	}
	if version.status != 0 {
		return errors.New("Firecracker sandbox failed; bubblewrap needs unprivileged user namespaces and a static Firecracker binary: " +
			text(tail(version.stderr, errorTail)))
	}
	return nil
}

// configuration is the guest of this bunker: the shared image, the bunker's own disk, the seed and the vsock device.
func (f *firecracker) configuration() machine {
	var config machine
	config.Boot.Kernel, config.Boot.Args = sandboxKernel, firecrackerBootArgs
	config.Drives = []drive{
		{ID: imageDrive, Path: sandboxImage, Root: true, ReadOnly: true},
		{ID: stateDrive, Path: sandboxState, Cache: writebackCache},
		{ID: seedDrive, Path: sandboxSeed, ReadOnly: true}}
	config.Config.CPUs, config.Config.Memory = f.bunker.settings.CPUs, f.bunker.settings.Memory
	config.Network = []struct{}{}
	config.Vsock.CID, config.Vsock.Socket = guestCID, path.Join(sandboxRuntime, vsockSocket)
	return config
}

// mounts is what the sandbox shows Firecracker of the host: the kernel, the three disks and the runtime directory.
func (f *firecracker) mounts(kernel, image string) []string {
	b := f.bunker
	return []string{"--ro-bind", kernel, sandboxKernel, "--ro-bind", image, sandboxImage,
		"--bind", filepath.Join(b.directory, stateDiskFile), sandboxState,
		"--ro-bind", filepath.Join(b.runtime, seedDiskFile), sandboxSeed, "--bind", b.runtime, sandboxRuntime}
}

func (f *firecracker) boot(ctx context.Context) error {
	b := f.bunker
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
	kernel, err := b.host.fetch(ctx, pinned)
	if err != nil {
		return err
	}
	image, err := b.host.imageDisk(ctx)
	if err != nil {
		return err
	}
	config, err := json.Marshal(f.configuration())
	if err != nil {
		return err
	}
	if err := state.Write(filepath.Join(b.runtime, machineFile), config); err != nil {
		return err
	}
	binary, err := b.host.derived(ctx, vm.Assets().Firecracker, binarySuffix, extractFirecracker)
	if err != nil {
		return err
	}
	command, err := b.host.sandbox(binary, f.mounts(kernel, image)...)
	if err != nil {
		return err
	}
	// The hypervisor inherits the run lock, so that the next launch waits for it to end.
	b.process, err = b.host.spawn(append(command, "--api-sock", path.Join(sandboxRuntime, apiSocket), "--config-file", path.Join(sandboxRuntime, machineFile)), false, b.running)
	return err
}

// halt presses the guest's Ctrl+Alt+Del, on which its init shuts down.
func (f *firecracker) halt() {
	socket := filepath.Join(f.bunker.runtime, apiSocket)
	client := http.Client{Timeout: apiTimeout, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", socket)
		}}}
	request, err := http.NewRequest(http.MethodPut, actionsAddress, strings.NewReader(ctrlAltDel))
	if err != nil {
		return
	}
	request.Header.Set(contentTypeHeader, jsonContent)
	if response, err := client.Do(request); err == nil {
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
	}
}
