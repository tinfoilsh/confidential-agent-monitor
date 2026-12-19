package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/bunker"
	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/profile"
)

// capture runs the client with args and returns what it wrote and its exit status.
func capture(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	files := [2]*os.File{}
	saved := [2]*os.File{os.Stdout, os.Stderr}
	for i := range files {
		file, err := os.Create(filepath.Join(t.TempDir(), "output"))
		if err != nil {
			t.Fatal(err)
		}
		files[i] = file
	}
	os.Stdout, os.Stderr = files[0], files[1]
	code = run(args)
	os.Stdout, os.Stderr = saved[0], saved[1]
	read := func(file *os.File) string {
		file.Seek(0, io.SeekStart)
		data, _ := io.ReadAll(file)
		file.Close()
		return string(data)
	}
	return read(files[0]), read(files[1]), code
}

func TestHelp(t *testing.T) {
	stdout, _, code := capture(t, "--help")
	if code != 0 || !strings.Contains(stdout, "  connections ") || !strings.Contains(stdout, "--client-config") || strings.Contains(stdout, "_guest") || strings.Contains(stdout, "completion") {
		t.Errorf("--help exited %d with %q", code, stdout)
	}
	if stdout, _, code := capture(t, "--version"); code != 0 || stdout != "perimeter dev\n" {
		t.Errorf("--version exited %d with %q", code, stdout)
	}
	// The bunker image checks the first four when it is built.
	for _, command := range [][]string{{"run", "--help"}, {"mcp", "serve", "--help"}, {"catalog", "--help"}, {"policy", "propose", "--help"},
		{"setup", "-h"}, {"launch", "--help"}, {"export", "--help"}, {"activity", "--help"}, {"shell", "--help"}, {"policy", "--help"}} {
		stdout, stderr, code := capture(t, command...)
		if code != 0 || !strings.Contains(stdout, "perimeter "+command[0]) || stderr != "" {
			t.Errorf("%v exited %d with %q and %q", command, code, stdout, stderr)
		}
	}
	if stdout, _, _ := capture(t, "setup", "--help"); !strings.Contains(stdout, "firecracker, vfkit, docker, bwrap") {
		t.Errorf("setup --help does not list the backends: %q", stdout)
	}
	if stdout, _, _ := capture(t, "launch", "--help"); !strings.Contains(stdout, "claude, codex, opencode, pi, or shell") {
		t.Errorf("launch --help does not list the agents: %q", stdout)
	}
}

func TestCommandLinesThatCannotBeRead(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, misuse := range [][]string{{}, {"nothing"}, {"--timeout", "0", "connections"}, {"--timeout", "soon", "connections"}, {"--bogus"},
		{"connections", "--bogus"}, {"connections", "extra"}, {"policy"}, {"policy", "frobnicate"}, {"policy", "status"}, {"policy", "propose"},
		{"mcp"}, {"launch"}, {"export"}, {"setup", "--backend", "qemu"}, {"setup", "--cpus", "many"}, {"policy", "explain"}, {"_agent", "claude"}} {
		stdout, stderr, code := capture(t, misuse...)
		if code != usageStatus || stdout != "" || !strings.HasPrefix(stderr, "perimeter: error: ") {
			t.Errorf("%v exited %d with %q and %q", misuse, code, stdout, stderr)
		}
	}
}

func TestSetupSavesTheDefaultBackend(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"generation": 1, "host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPLqxS1XBkkBvJMfdcZ9Qr46OuFJ6sG6ZJqK0yX9D0sX", "config": {}}`)
	}))
	defer server.Close()
	key := filepath.Join(home, "owner.key")
	if err := os.WriteFile(key, []byte("correct horse battery staple\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := capture(t, "setup", "--owner-url", server.URL, "--endpoint", "127.0.0.1:2223", "--owner-key-file", key); code != 0 {
		t.Fatalf("setup exited %d with %q", code, stderr)
	}
	if launch, err := profile.LoadLaunch(profile.DefaultConfig(), profile.DefaultName); err != nil || launch.Backend != bunker.DefaultBackend() {
		t.Errorf("launch = %+v, %v", launch, err)
	}
}

func TestCommandsThatNeedNoPerimeter(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for args, want := range map[string]string{
		"run":                              "perimeter: usage: perimeter run [--connection NAME] -- COMMAND [ARG ...]\n",
		"mcp serve --listen 10.0.0.1:80":   "perimeter: --listen must be a loopback IP and port, for example 127.0.0.1:8400 or [::1]:8400\n",
		"activity":                         "perimeter: run perimeter setup first for this profile\n",
		"launch shell":                     "perimeter: run perimeter setup first for this profile\n",
		"launch emacs":                     "perimeter: unknown agent \"emacs\"; choose claude, codex, opencode, pi or shell\n",
		"--profile a/b stop":               "perimeter: profile name must contain only letters, digits, underscores and hyphens\n",
		"policy --owner-url http://x show": "perimeter: provide both --owner-url and --owner-key-file\n",
		"policy diff -":                    "perimeter: provide both --owner-url and --owner-key-file\n",
		"policy show --effective":          "perimeter: provide both --owner-url and --owner-key-file\n",
		"policy --owner-url http://127.0.0.1:1 --owner-key-file k explain web": "perimeter: explain and proposal commands use the agent's SSH identity; omit owner options\n",
		"policy propose --reason r --delete x":                                 "perimeter: --delete requires a JSON Pointer, for example /connections/github\n",
		"--profile absent connections":                                         "",
	} {
		_, stderr, code := capture(t, strings.Fields(args)...)
		if code != failureStatus || want != "" && stderr != want || want == "" && !strings.HasPrefix(stderr, `perimeter: cannot load profile "absent" from `) {
			t.Errorf("%q exited %d with %q", args, code, stderr)
		}
	}
}

func TestRunChild(t *testing.T) {
	in := &invocation{}
	healthy := func() error { return nil }
	env := []string{"PATH=" + os.Getenv("PATH"), "GREETING=hello"}
	if err := in.runChild(healthy, []string{"sh", "-c", `test "$GREETING" = hello && exit 7`}, env); in.status != 7 || err != nil {
		t.Errorf("exit status = %d, %v", in.status, err)
	}
	if err := in.runChild(healthy, []string{"sh", "-c", "kill -TERM $$"}, env); in.status != signalStatus+int(syscall.SIGTERM) || err != nil {
		t.Errorf("a child ended by a signal = %d, %v", in.status, err)
	}
	if err := in.runChild(healthy, []string{"/nonexistent/command"}, env); err == nil {
		t.Error("a command that does not exist ran")
	}
	// The child ends when what it depends on is gone, and so do the jobs it left in the background.
	marker := filepath.Join(t.TempDir(), "pid")
	gone := errors.New("SSH tunnel stopped")
	calls := 0
	failing := func() error {
		if calls++; calls > 4 {
			return gone
		}
		return nil
	}
	if err := in.runChild(failing, []string{"sh", "-c", "echo $$ > " + marker + "; sleep 60"}, env); !errors.Is(err, gone) {
		t.Errorf("err = %v", err)
	}
	var pid int
	data, _ := os.ReadFile(marker)
	fmt.Sscan(string(data), &pid)
	if pid == 0 || syscall.Kill(pid, 0) == nil {
		t.Errorf("the child %d still runs", pid)
	}
	// A signal to the client goes to the child, whose status the client then reports.
	ready := filepath.Join(t.TempDir(), "ready")
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		for {
			in.mu.Lock()
			forward := in.forward
			in.mu.Unlock()
			if _, err := os.Stat(ready); err == nil && forward != nil {
				forward <- syscall.SIGINT
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	if err := in.runChild(healthy, []string{"sh", "-c", "trap 'exit 3' INT; touch " + ready + "; sleep 60 & wait"}, env); in.status != 3 || err != nil {
		t.Errorf("a forwarded signal = %d, %v", in.status, err)
	}
	<-sent
}

func TestHostEnvironment(t *testing.T) {
	t.Setenv("LC_ALL", "C")
	t.Setenv("ANTHROPIC_API_KEY", "secret")
	t.Setenv("TERM", "xterm")
	env := hostEnvironment()
	if !slices.Contains(env, "LC_ALL=C") || !slices.Contains(env, "TERM=xterm") || slices.ContainsFunc(env, func(entry string) bool { return strings.HasPrefix(entry, "ANTHROPIC_API_KEY=") }) {
		t.Errorf("env = %v", env)
	}
}
