package bunker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	// How long a command that was told to end may take before it is killed and its output abandoned.
	endGrace = 2 * time.Second
	// How much of its guest's console a launch keeps.
	logBytes = 65536
	logBlock = 4096

	// The variables of the client's environment that a host command sees, by name and by prefix.
	keptVariables = "PATH HOME USER LOGNAME LANG TERM TMPDIR TZ XDG_RUNTIME_DIR"
	keptPrefix    = "LC_"

	// The characters that a POSIX shell takes as they are, and a single quote inside single quotes.
	shellPlain  = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@%+=:,./-"
	shellQuote  = "'"
	quotedQuote = `'"'"'`
)

// arch names this machine as uname does, which is how the manifest keys its systems.
func arch() string {
	switch runtime.GOARCH {
	case goIntel:
		return unameIntel
	case goARM:
		return unameARM
	}
	return runtime.GOARCH
}

// host is this computer as a launch uses it. Its commands see only the part of the client's environment that they need
// to run and to speak the user's language.
type host struct{ env []string }

func newHost(env []string) host {
	kept := []string{}
	for _, entry := range env {
		name, _, _ := strings.Cut(entry, "=")
		if slices.Contains(strings.Fields(keptVariables), name) || strings.HasPrefix(name, keptPrefix) {
			kept = append(kept, entry)
		}
	}
	return host{kept}
}

// variable returns the environment's last setting of name, which is the one a command sees.
func (h host) variable(name string) (string, bool) {
	for _, entry := range slices.Backward(h.env) {
		if key, value, _ := strings.Cut(entry, "="); key == name {
			return value, true
		}
	}
	return "", false
}

// find resolves a command in the environment's PATH. Like os/exec, it never takes a bare name from a relative
// directory.
func (h host) find(name string) (string, error) {
	if strings.ContainsRune(name, filepath.Separator) {
		return exec.LookPath(name)
	}
	path, _ := h.variable(pathVariable)
	for _, directory := range filepath.SplitList(path) {
		if !filepath.IsAbs(directory) {
			continue
		}
		if found, err := exec.LookPath(filepath.Join(directory, name)); err == nil {
			return found, nil
		}
	}
	return "", &exec.Error{Name: name, Err: exec.ErrNotFound}
}

func (h host) require(executables ...string) error {
	for _, executable := range executables {
		if _, err := h.find(executable); err != nil {
			return fmt.Errorf("%s is required for this bunker backend", executable)
		}
	}
	return nil
}

// tar names GNU tar, which macOS has only as gtar: its own tar cannot leave out what a project ignores.
func (h host) tar() string {
	if _, err := h.find(gnuTarProgram); err == nil || runtime.GOOS == darwin {
		return gnuTarProgram
	}
	return tarProgram
}

// command prepares a command that ends with ctx. It is told to terminate first, on which ssh also ends the command
// that carries its connection, and killed when that takes too long.
func (h host) command(ctx context.Context, argv []string) *exec.Cmd {
	path, err := h.find(argv[0])
	if err != nil {
		path = argv[0]
	}
	command := exec.CommandContext(ctx, path, argv[1:]...)
	command.Args[0], command.Err, command.Env = argv[0], err, h.env
	command.Cancel = func() error { return command.Process.Signal(syscall.SIGTERM) }
	command.WaitDelay = endGrace
	return command
}

// result is how a command ended.
type result struct {
	status         int
	stdout, stderr []byte
}

// execute runs a command to its end, which timeout or the end of ctx forces, and returns how it exited.
func (h host) execute(ctx context.Context, timeout time.Duration, stdin io.Reader, argv ...string) (result, error) {
	limited, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	command := h.command(limited, argv)
	var stdout, stderr bytes.Buffer
	command.Stdin, command.Stdout, command.Stderr = stdin, &stdout, &stderr
	err := command.Run()
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return result{}, context.Cause(ctx)
	case err == nil || errors.Is(err, exec.ErrWaitDelay):
	case limited.Err() != nil:
		return result{}, fmt.Errorf("%s timed out after %d seconds", filepath.Base(argv[0]), int(timeout.Seconds()))
	case errors.As(err, &exit):
	default:
		return result{}, err
	}
	return result{command.ProcessState.ExitCode(), stdout.Bytes(), stderr.Bytes()}, nil
}

// run is execute for a command that must succeed. It returns what the command printed.
func (h host) run(ctx context.Context, timeout time.Duration, stdin io.Reader, argv ...string) ([]byte, error) {
	result, err := h.execute(ctx, timeout, stdin, argv...)
	if err != nil {
		return nil, err
	}
	if result.status != 0 {
		message := fmt.Sprintf("%s exited with status %d", filepath.Base(argv[0]), result.status)
		if detail := text(tail(bytes.TrimSpace(result.stderr), errorTail)); detail != "" {
			message += ": " + detail
		}
		return nil, errors.New(message)
	}
	return result.stdout, nil
}

// process is a bunker's hypervisor or container engine, and the end of what it printed.
type process struct {
	command *exec.Cmd
	output  *os.File
	// exited closes when the command has ended, and drained when its output has.
	exited, drained chan struct{}
	mutex           sync.Mutex
	log             []byte
}

// spawn starts a command that outlives the launch's context, in a session of its own when detached is set, holding
// open the files in inherit.
func (h host) spawn(argv []string, detached bool, inherit ...*os.File) (*process, error) {
	output, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	command := h.command(context.Background(), argv)
	command.Stdout, command.Stderr = writer, writer
	command.ExtraFiles = inherit
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: detached}
	err = command.Start()
	writer.Close()
	if err != nil {
		output.Close()
		return nil, err
	}
	p := &process{command: command, output: output, exited: make(chan struct{}), drained: make(chan struct{})}
	go func() {
		command.Wait()
		close(p.exited)
	}()
	go p.read()
	return p, nil
}

func (p *process) read() {
	defer close(p.drained)
	block := make([]byte, logBlock)
	for {
		n, err := p.output.Read(block)
		p.mutex.Lock()
		p.log = append(p.log, block[:n]...)
		p.log = slices.Delete(p.log, 0, max(len(p.log)-logBytes, 0))
		p.mutex.Unlock()
		if err != nil {
			return
		}
	}
}

func (p *process) alive() bool {
	select {
	case <-p.exited:
		return false
	default:
		return true
	}
}

// wait reports whether the command ended within limit.
func (p *process) wait(limit time.Duration) bool {
	select {
	case <-p.exited:
		return true
	case <-time.After(limit):
		return false
	}
}

func (p *process) kill() {
	p.command.Process.Kill()
}

// close gives the rest of the output a moment to arrive, then stops reading it.
func (p *process) close() {
	select {
	case <-p.drained:
	case <-time.After(logWait):
	}
	p.output.Close()
}

// tail returns the last limit bytes of what the command printed.
func (p *process) tail(limit int) []byte {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	return bytes.Clone(tail(p.log, limit))
}

func tail(data []byte, limit int) []byte {
	return data[max(len(data)-limit, 0):]
}

// text makes a command's output printable.
func text(data []byte) string {
	return strings.ToValidUTF8(string(data), string(utf8.RuneError))
}

// shellJoin writes argv as one line that a POSIX shell splits back into the same words.
func shellJoin(argv []string) string {
	quoted := make([]string, len(argv))
	for i, word := range argv {
		if quoted[i] = word; word == "" || strings.Trim(word, shellPlain) != "" {
			quoted[i] = shellQuote + strings.ReplaceAll(word, shellQuote, quotedQuote) + shellQuote
		}
	}
	return strings.Join(quoted, " ")
}
