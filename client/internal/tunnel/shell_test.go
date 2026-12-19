package tunnel

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestQuote(t *testing.T) {
	for text, want := range map[string]string{
		"":                      `''`,
		"abc":                   `abc`,
		"a b":                   `'a b'`,
		"it's":                  `'it'"'"'s'`,
		"a/b.c-d_e@f%g+h=i:j,k": `a/b.c-d_e@f%g+h=i:j,k`,
		"$HOME":                 `'$HOME'`,
		"é":                     `'é'`,
		"a\nb":                  "'a\nb'",
		"'":                     `''"'"''`,
		"~":                     `'~'`,
		"tfm_abc-DEF":           `tfm_abc-DEF`,
		"!x":                    `'!x'`,
		"a'b'c":                 `'a'"'"'b'"'"'c'`,
	} {
		if got := quote(text); got != want {
			t.Errorf("quote(%q) = %s, want %s", text, got, want)
		}
	}
}

func TestShell(t *testing.T) {
	env := func() map[string]string {
		return map[string]string{"PATH": "/usr/bin:/bin", "GREETING": "it's here", "EMPTY": "", "not-a-name": "x", "1X": "y",
			"MONITOR_CLIENT_PROFILE": "my profile/1", "ZDOTDIR": "/home/user"}
	}
	const exports = "export EMPTY=''\nexport GREETING='it'\"'\"'s here'\nexport MONITOR_CLIENT_PROFILE='my profile/1'\nexport PATH=/usr/bin:/bin\nexport ZDOTDIR=/home/user\n"

	session := testSession(t, "", nil)
	directory := session.Directory()
	variables := env()
	command, err := session.Shell(variables, "/usr/local/bin/bash")
	if want := []string{"/usr/local/bin/bash", "--noprofile", "--rcfile", directory + "/bashrc", "-i"}; err != nil || !slices.Equal(command, want) {
		t.Errorf("Shell for bash = %q, %v, want %q", command, err, want)
	}
	wantRC := exports + "PS1='[perimeter:my_profile_1] \\w\\$ '\n" +
		"trap 'jobs -pr | while read -r pid; do kill -HUP -- -\"$pid\" 2>/dev/null; done' EXIT\n"
	if got := read(t, filepath.Join(directory, "bashrc")); got != wantRC {
		t.Errorf("bashrc =\n%s\nwant\n%s", got, wantRC)
	}
	if variables["ZDOTDIR"] != "/home/user" {
		t.Errorf("Shell for bash set ZDOTDIR to %q", variables["ZDOTDIR"])
	}

	command, err = session.Shell(variables, "zsh")
	if want := []string{"zsh", "-d", "-i"}; err != nil || !slices.Equal(command, want) {
		t.Errorf("Shell for zsh = %q, %v, want %q", command, err, want)
	}
	if got, want := read(t, filepath.Join(directory, ".zshrc")), exports+"PROMPT='[perimeter:my_profile_1] %~%# '\n"; got != want {
		t.Errorf(".zshrc =\n%s\nwant\n%s", got, want)
	}
	if got := read(t, filepath.Join(directory, ".zshenv")); got != "unsetopt GLOBAL_RCS\n" {
		t.Errorf(".zshenv = %q", got)
	}
	if variables["ZDOTDIR"] != directory {
		t.Errorf("Shell for zsh left ZDOTDIR at %q", variables["ZDOTDIR"])
	}

	for _, shell := range []string{"/bin/sh", "fish", "/bin/bash/x", ""} {
		if _, err := session.Shell(env(), shell); err == nil || err.Error() != "perimeter shell supports bash and zsh; use --shell /path/to/bash" {
			t.Errorf("Shell(%q) = %v", shell, err)
		}
	}
}
