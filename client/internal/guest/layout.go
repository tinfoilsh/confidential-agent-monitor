//go:build linux

package guest

import (
	"io/fs"
	"time"
)

// The kinds of init.
const (
	vmKind        = "vm"
	containerKind = "container"
	publishKind   = "publish"
	processKind   = "process"
)

// Where the host puts the seed and the link socket, and the seed's entries. The host's bunker package knows the same
// names.
const (
	guestSeed          = "/run/seed"
	hostSeed           = "/run/host/seed"
	hostLink           = "/run/host/link"
	seedAuthorizedKeys = "authorized_keys"
	seedHostKey        = "host_key"
	seedIdentity       = "id"
	seedKnownHosts     = "known_hosts"
	seedClient         = "perimeter"
	seedSSHConfig      = "ssh_config"
	seedWorkspace      = "workspace.tar"
)

// What the init installs in the guest, and the agent it installs it for. client, sshConfigFlag and sshConfig mirror
// bunker.GuestCLI, and linkPort mirrors bunker.LinkPort.
const (
	client          = "/opt/monitor/perimeter"
	configDirectory = "/home/agent/.config/perimeter"
	sshConfigFlag   = "--ssh-config"
	sshConfig       = configDirectory + "/" + seedSSHConfig
	networkCommand  = "network"
	agentSSH        = "/home/agent/.ssh"
	authorizedKeys  = agentSSH + "/" + seedAuthorizedKeys
	workspace       = "/workspace"
	workspaceMarker = "/var/lib/monitor/workspace-ready"
	rootID          = 0
	agentID         = 1000
	linkPort        = 2223
	loopback        = "127.0.0.1"
	routeHost       = "perimeter-route"
)

// The guest's sshd, and the files that send name lookups to the TUN peer of perimeter network, where sing-box answers
// DNS.
const (
	sshPort      = 22
	sshdProgram  = "/usr/sbin/sshd"
	sshdConfig   = "/etc/ssh/sshd_config.monitor"
	sshdHostKey  = "/run/sshd/host_key"
	networkDNS   = "100.127.255.2"
	resolverFile = "/etc/resolv.conf"
	resolver     = "nameserver " + networkDNS + "\noptions timeout:1 attempts:2\n"
	hostsFile    = "/etc/hosts"
	localHosts   = loopback + " localhost\n::1 localhost\n"
)

// The guest's programs that the init runs, and the PATH it finds them in when the kernel gave it none.
const (
	sshProgram   = "ssh"
	tarProgram   = "tar"
	chownProgram = "chown"
	mountProgram = "mount"
	pathPrefix   = "PATH="
	defaultPath  = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	rootMount    = "/"
	readOnly     = "remount,ro"
)

// Modes of what everyone in the guest may read, and of what only its owner may use.
const (
	publicDirectory  fs.FileMode = 0o755
	publicProgram    fs.FileMode = 0o755
	publicFile       fs.FileMode = 0o644
	privateDirectory fs.FileMode = 0o700
	privateFile      fs.FileMode = 0o600
)

// The exit status and the message prefix of an init that failed, and what a shell adds to the number of the signal
// that ended a command.
const (
	failureStatus = 1
	messagePrefix = "perimeter:"
	signalStatus  = 128
	retryDelay    = 2 * time.Second
)

// A machine's first process, the process number that stands for every process, and the pace of its shutdown.
const (
	firstProcess = 1
	everyProcess = -1
	reapInterval = 200 * time.Millisecond
	termGrace    = 500 * time.Millisecond
	restartWait  = time.Second
)

// The limits of the connections that the init relays.
const (
	maxConnections = 64
	listenBacklog  = 32
	connectTimeout = 10 * time.Second
	acceptPause    = 100 * time.Millisecond
	vsockName      = "vsock"
)
