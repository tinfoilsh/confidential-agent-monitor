package bunker

import "io/fs"

// Modes of what only this user may use, and the part of a mode that lets others in.
const (
	privateDirectory fs.FileMode = 0o700
	privateFile      fs.FileMode = 0o600
	privateProgram   fs.FileMode = 0o700
	othersAccess     fs.FileMode = 0o077
)

// The files of a bunker's directory. hostKeyFile also names the Perimeter's pinned key in the profile's directory.
const (
	adminKeyFile    = "admin"
	hostKeyFile     = "host_key"
	knownHostsFile  = "known_hosts"
	identityFile    = "id"
	stateDiskFile   = "state.ext4"
	partialDiskFile = "state.partial"
	initializedFile = "initialized"
	initializedMark = "1\n"
	runtimeFile     = "runtime.json"
	runLockFile     = "running.lock"
	consoleLogFile  = "console.log"
	upperDirectory  = "upper"
	workDirectory   = "work"
)

// The files of a launch's runtime directory.
const (
	seedDirectory   = "seed"
	seedDiskFile    = "seed.ext4"
	seedArchiveFile = "seed.tar"
	controlSocket   = "control.sock"
	linkSocket      = "link"
	vsockSocket     = "vsock"
	apiSocket       = "api.sock"
	machineFile     = "firecracker.json"
	initrdFile      = "initrd"
	sshControlFile  = "ssh.ctl"
	sshLogFile      = "ssh.log"
)

// The seed's entries, which the guest's init installs.
const (
	seedAuthorizedKeys = "authorized_keys"
	seedHostKey        = "host_key"
	seedIdentity       = "id"
	seedKnownHosts     = "known_hosts"
	seedClient         = "perimeter"
	seedSSHConfig      = "ssh_config"
	seedShim           = "guest.py"
	seedWorkspace      = "workspace.tar"
)

// The cache of pinned assets under the user's home directory, and the suffixes of what is built from an asset.
const (
	cacheDirectory     = ".local/share/perimeter"
	artifactsDirectory = "artifacts"
	imageLockFile      = "image.lock"
	partialSuffix      = ".partial"
	diskSuffix         = ".ext4"
	binarySuffix       = ".bin"
	treeSuffix         = ".tree"
)

// The guest's paths that the host names. The guest's init knows the same ones.
const (
	guestProgram    = "/opt/monitor/perimeter"
	guestConfig     = "/home/agent/.config/perimeter"
	guestSSHConfig  = guestConfig + "/" + seedSSHConfig
	guestIdentity   = guestConfig + "/" + seedIdentity
	guestKnownHosts = guestConfig + "/" + seedKnownHosts
	guestHome       = "/home/agent"
	guestWorkspace  = "/workspace"
	guestState      = "/var/lib/monitor"
	guestSeed       = "/run/seed"
	guestSeedClient = guestSeed + "/" + seedClient
	guestRun        = "/run"
	guestTmp        = "/tmp"
	guestProc       = "/proc"
	guestDev        = "/dev"
	guestRoot       = "/"
	guestNull       = "/dev/null"
	guestInit       = "/sbin/monitor-init"
	guestSSHD       = "/usr/sbin/sshd"
	guestSSHDConfig = "/etc/ssh/sshd_config.monitor"
	guestPath       = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

// The guest's users, the client's hidden commands and the kinds of init that the host starts in a guest.
const (
	agentUser      = "agent"
	agentUID       = 1000
	rootUser       = "root"
	connectCommand = "_vm-connect"
	guestCommand   = "_guest"
	containerKind  = "container"
	publishKind    = "publish"
	processKind    = "process"
)

// How the host and the guest reach each other and the Perimeter over SSH.
const (
	sshPort          = 22
	loopback         = "127.0.0.1"
	guestAlias       = "monitor-vm"
	guestLogin       = agentUser + "@" + guestAlias
	workspaceCommand = "cd " + guestWorkspace + " && exec "
	perimeterAlias   = "monitor-server"
	perimeterUser    = "monitor"
	perimeterHost    = "perimeter"
	routeHost        = "perimeter-route"
)

// The host's programs that bunkers run, and the variables of its environment that they read.
const (
	sshProgram    = "ssh"
	tarProgram    = "tar"
	gnuTarProgram = "gtar"
	gitProgram    = "git"
	mke2fsProgram = "mke2fs"
	bwrapProgram  = "bwrap"
	scriptProgram = "script"
	netcatProgram = "nc"
	chmodProgram  = "chmod"

	pathVariable = "PATH"
	homeVariable = "HOME"
	termVariable = "TERM"
	userVariable = "USER"
)

// The systems that backends are limited to, and the machine architectures as Go names them and as uname does.
const (
	linux, darwin       = "linux", "darwin"
	goIntel, unameIntel = "amd64", "x86_64"
	goARM, unameARM     = "arm64", "aarch64"
)
