package tunnel

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	shellBash = "bash"
	shellZsh  = "zsh"
	bashFile  = "bashrc"
	zshEnv    = ".zshenv"
	zshFile   = ".zshrc"
	// safeCharacters need no quoting in a shell, along with letters and digits.
	safeCharacters = "_@%+=:,./-"
	// labelCharacters stay in the profile's name in a prompt, along with letters and digits.
	labelCharacters = "_.-"
)

func alphanumeric(r rune) bool {
	return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9'
}

// quote writes text as one word of a POSIX shell.
func quote(text string) string {
	switch {
	case text == "":
		return "''"
	case !strings.ContainsFunc(text, func(r rune) bool { return !alphanumeric(r) && !strings.ContainsRune(safeCharacters, r) }):
		return text
	}
	return "'" + strings.ReplaceAll(text, "'", `'"'"'`) + "'"
}

// Shell is the command of an interactive bash or zsh with the environment env. It writes the shell's startup files
// into the session's directory, and for zsh points ZDOTDIR in env at them.
func (s *Session) Shell(env map[string]string, shell string) ([]string, error) {
	name := filepath.Base(shell)
	if name != shellBash && name != shellZsh {
		return nil, errors.New("perimeter shell supports bash and zsh; use --shell /path/to/bash")
	}
	label := strings.Map(func(r rune) rune {
		if alphanumeric(r) || strings.ContainsRune(labelCharacters, r) {
			return r
		}
		return '_'
	}, env[variableProfile])
	// The user's startup files are skipped on purpose: they could quietly change which connections are selected and
	// where traffic goes. zsh reads the system's zshenv first whatever it is told.
	var exports strings.Builder
	for _, name := range slices.Sorted(maps.Keys(env)) {
		if identifier.MatchString(name) {
			exports.WriteString("export " + name + "=" + quote(env[name]) + "\n")
		}
	}
	write := func(file, content string) error {
		return os.WriteFile(filepath.Join(s.directory, file), []byte(content), privateFile)
	}
	if name == shellBash {
		rc := exports.String() + "PS1='[perimeter:" + label + `] \w\$ '` + "\n" +
			`trap 'jobs -pr | while read -r pid; do kill -HUP -- -"$pid" 2>/dev/null; done' EXIT` + "\n"
		if err := write(bashFile, rc); err != nil {
			return nil, err
		}
		return []string{shell, "--noprofile", "--rcfile", filepath.Join(s.directory, bashFile), "-i"}, nil
	}
	if err := errors.Join(write(zshEnv, "unsetopt GLOBAL_RCS\n"), write(zshFile, exports.String()+"PROMPT='[perimeter:"+label+"] %~%# '\n")); err != nil {
		return nil, err
	}
	env["ZDOTDIR"] = s.directory
	return []string{shell, "-d", "-i"}, nil
}
