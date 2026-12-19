//go:build linux

package guest

import (
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// machine is the first process of a virtual machine: it serves the guest's sshd on vsock, keeps the machine's network
// through the Perimeter up, and shuts the machine down when asked to or when sshd ends. It returns only when it fails.
func (s system) machine(signals <-chan os.Signal) error {
	// Shutting down ends every process and restarts the system, which only a machine of its own may do.
	if os.Getpid() != firstProcess {
		return errors.New("the vm init runs only as a virtual machine's first process")
	}
	if err := s.prepare(); err != nil {
		return err
	}
	go again(s.publish)
	go s.network()
	sshd, err := os.StartProcess(sshdProgram, []string{sshdProgram, "-D", "-e", "-f", sshdConfig},
		&os.ProcAttr{Env: s.env, Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}})
	if err != nil {
		return err
	}
	// The reaping below learns of sshd's end; nothing waits for this handle.
	pid := sshd.Pid
	sshd.Release()
	accept, err := listenVsock(sshPort)
	if err != nil {
		return fmt.Errorf("vsock port %d: %w", sshPort, err)
	}
	go serve(maxConnections, accept, dial("tcp", net.JoinHostPort(loopback, strconv.Itoa(sshPort))))
	poll := time.NewTicker(reapInterval)
	for stopping := false; !stopping; {
		select {
		case _, open := <-signals:
			if stopping = open; !open {
				signals = nil
			}
		case <-poll.C:
			stopping = slices.Contains(reap(), pid)
		}
	}
	unix.Kill(everyProcess, unix.SIGTERM)
	time.Sleep(termGrace)
	unix.Kill(everyProcess, unix.SIGKILL)
	unix.Sync()
	s.run(mountProgram, "-o", readOnly, rootMount)
	// Firecracker exits on guest reset. Some CI kernels merely halt on poweroff, leaving the VMM running, so flush and
	// remount before issuing a restart.
	if err := unix.Reboot(unix.LINUX_REBOOT_CMD_RESTART); err != nil {
		return fmt.Errorf("guest shutdown failed: %w", err)
	}
	for {
		time.Sleep(restartWait)
	}
}

// network routes the machine's traffic through the Perimeter for as long as the machine runs.
func (s system) network() {
	for _, file := range [][2]string{{hostsFile, localHosts}, {resolverFile, resolver}} {
		if err := os.WriteFile(file[0], []byte(file[1]), publicFile); err != nil {
			fmt.Fprintln(os.Stderr, messagePrefix, err)
			return
		}
	}
	again(func() {
		command := s.command(client, sshConfigFlag, sshConfig, networkCommand)
		command.Stdout, command.Stderr = os.Stdout, os.Stderr
		command.Run()
	})
}

// reap collects the children that have ended. The first process inherits every orphan, such as an agent's children.
func reap() []int {
	var reaped []int
	for {
		var status unix.WaitStatus
		pid, err := unix.Wait4(everyProcess, &status, unix.WNOHANG, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil || pid <= 0 {
			return reaped
		}
		reaped = append(reaped, pid)
	}
}
