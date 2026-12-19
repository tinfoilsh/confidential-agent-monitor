package bunker

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"
)

const (
	chmodTimeout = 300 * time.Second
	// Where the sandbox sees the launch's runtime directory and this client.
	sandboxHost   = "/run/host"
	sandboxClient = "/run/perimeter"
	// The terminal type of a command that has no terminal.
	noTerminal = "dumb"
	// The permissions that let a bunker's owner remove its directory.
	ownerAccess = "u+rwX"
)

// bwrap is a sandbox of unprivileged namespaces with only loopback. The image tree is a shared lower layer under each
// bunker's upper.
type bwrap struct {
	bunker *Bunker
	tree   string
}

func openBwrap(b *Bunker) backend { return &bwrap{bunker: b} }

func preflightBwrap(_ context.Context, h host, _ string) error {
	if runtime.GOOS != linux {
		return errors.New("bwrap bunkers require Linux")
	}
	return h.require(bwrapProgram, scriptProgram)
}

func (w *bwrap) boot(ctx context.Context) error {
	image, err := pinnedImage()
	if err != nil {
		return err
	}
	if w.tree, err = w.bunker.host.derived(ctx, image, treeSuffix, w.bunker.host.untar); err != nil {
		return err
	}
	for _, name := range []string{upperDirectory, workDirectory} {
		if err := os.Mkdir(filepath.Join(w.bunker.directory, name), privateDirectory); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	return nil
}

func (w *bwrap) ready(context.Context) error { return nil }

func (w *bwrap) halt() {}

func (w *bwrap) exec(argv []string, tty bool) []string {
	b := w.bunker
	program, err := b.host.find(bwrapProgram)
	if err != nil {
		program = bwrapProgram
	}
	term, set := b.host.variable(termVariable)
	if !set {
		term = noTerminal
	}
	user := strconv.Itoa(agentUID)
	command := []string{program, "--unshare-all", "--unshare-user", "--die-with-parent", "--cap-drop", "ALL",
		"--uid", user, "--gid", user, "--hostname", filepath.Base(b.directory),
		"--overlay-src", w.tree, "--overlay", filepath.Join(b.directory, upperDirectory), filepath.Join(b.directory, workDirectory), guestRoot,
		"--proc", guestProc, "--dev", guestDev, "--tmpfs", guestTmp, "--tmpfs", guestRun,
		"--ro-bind", b.runtime, sandboxHost, "--ro-bind", b.self, sandboxClient,
		"--clearenv", "--setenv", homeVariable, guestHome, "--setenv", userVariable, agentUser, "--setenv", pathVariable, guestPath,
		"--setenv", termVariable, term, "--chdir", guestWorkspace}
	if !tty {
		// Without a terminal of its own, the sandbox could inject input into the host's.
		command = append(command, "--new-session")
	}
	command = append(append(command, "--", sandboxClient, guestCommand, processKind), argv...)
	if tty {
		return []string{scriptProgram, "-qec", shellJoin(command), os.DevNull}
	}
	return command
}

func removeBwrap(ctx context.Context, h host, _ Settings, directory string) error {
	// The kernel leaves overlay work directories without permissions.
	if _, err := os.Stat(directory); err != nil {
		return nil
	}
	_, err := h.run(ctx, chmodTimeout, nil, chmodProgram, "-R", ownerAccess, directory)
	return err
}
