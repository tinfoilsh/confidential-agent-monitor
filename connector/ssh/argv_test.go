package ssh

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A byte with its high bit set joins its token to the previous one.
const join = 0x80

var tokens = []string{"echo", "a", "b", "*", "?", "[ab]", "~", "~/x", "a=~", "c:~", "HEAD~1", "{a,b}", "{}", "x{1..2}", "'*'", `"~"`, `\*`, "=echo", "-n"}

// FuzzArgv checks that the argv the facts describe is what bash, dash and zsh run for the command, in a directory whose files globs match.
func FuzzArgv(f *testing.F) {
	dir := f.TempDir()
	for _, name := range []string{"a", "b", "ab"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			f.Fatal(err)
		}
	}
	var shells []string
	for _, shell := range []string{"bash", "dash", "zsh"} {
		if found, err := exec.LookPath(shell); err == nil {
			shells = append(shells, found)
		}
	}
	if len(shells) == 0 {
		f.Skip("no bash, dash or zsh is installed")
	}
	f.Add([]byte{0, 3})
	f.Add([]byte{0, 6})
	f.Add([]byte{0, 8})
	f.Add([]byte{0, 11})
	f.Add([]byte{0, 17})
	f.Fuzz(func(t *testing.T, trace []byte) {
		var command strings.Builder
		for _, b := range trace {
			if command.Len() > 0 && b&join == 0 {
				command.WriteByte(' ')
			}
			command.WriteString(tokens[int(b&^join)%len(tokens)])
		}
		described := argv(command.String())
		if described == nil {
			return
		}
		for _, shell := range shells {
			run := exec.Command(shell, "-c", `f() { printf '%s\0' "$@"; }; f `+command.String())
			run.Dir, run.Env = dir, []string{"HOME=/home/agent", "PATH=" + os.Getenv("PATH")}
			out, err := run.Output()
			if err != nil {
				continue
			}
			if ran := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00"); !slices.Equal(ran, described) {
				t.Errorf("%s runs %s as %q, described as %q", filepath.Base(shell), command.String(), ran, described)
			}
		}
	})
}
