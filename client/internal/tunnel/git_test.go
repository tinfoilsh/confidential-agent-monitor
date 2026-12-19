package tunnel

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tinfoilsh/confidential-agent-monitor/client/agent"
)

func TestGithubSlots(t *testing.T) {
	var connections []agent.Connection
	listing := "[" + githubConnection + "," + postgresConnection + `, {"name": "others", "placeholders": {"token": "tfm_x"}, "slots": [
		{"origin": "https://github.com", "value": "missing", "basic": "password"},
		{"origin": "https://github.com", "value": "token", "basic": "username"},
		{"origin": "https://gitlab.com", "value": "token", "basic": "password"}]}]`
	if err := json.Unmarshal([]byte(listing), &connections); err != nil {
		t.Fatal(err)
	}
	slots := githubSlots(connections)
	if want := []gitSlot{{"https://github.com", "", "tfm_gh"}, {"https://github.com", "/org", "tfm_gh"}}; !slices.Equal(slots, want) {
		t.Errorf("githubSlots = %v, want %v", slots, want)
	}
	if got := githubSlots(nil); got == nil || len(got) != 0 {
		t.Errorf("githubSlots of nothing = %#v, want an empty list", got)
	}
}

func TestSSHRewrites(t *testing.T) {
	slots := []gitSlot{{Origin: "https://github.com", Path: "/b"}, {Origin: "https://Git.Example.com:8443"}, {Origin: "https://github.com"}}
	want := []setting{
		{"url.https://Git.Example.com:8443/.insteadOf", "git@git.example.com:"}, {"url.https://Git.Example.com:8443/.insteadOf", "ssh://git@git.example.com/"},
		{"url.https://github.com/.insteadOf", "git@github.com:"}, {"url.https://github.com/.insteadOf", "ssh://git@github.com/"},
	}
	if got := sshRewrites(slots); !slices.Equal(got, want) {
		t.Errorf("sshRewrites = %v, want %v", got, want)
	}
	if got := sshRewrites(nil); len(got) != 0 {
		t.Errorf("sshRewrites of nothing = %v", got)
	}
}

func TestGitConfig(t *testing.T) {
	settings := []setting{{"a.b", "1"}, {"c.d", ""}}
	tests := []struct {
		inherited string
		count     string
		want      []setting
	}{
		{"0", "2", []setting{{"GIT_CONFIG_KEY_0", "a.b"}, {"GIT_CONFIG_VALUE_0", "1"}, {"GIT_CONFIG_KEY_1", "c.d"}, {"GIT_CONFIG_VALUE_1", ""}, {"GIT_TERMINAL_PROMPT", "0"}}},
		{"2", "4", []setting{{"GIT_CONFIG_KEY_2", "a.b"}, {"GIT_CONFIG_VALUE_2", "1"}, {"GIT_CONFIG_KEY_3", "c.d"}, {"GIT_CONFIG_VALUE_3", ""}, {"GIT_TERMINAL_PROMPT", "0"}}},
		{" 07\n", "9", []setting{{"GIT_CONFIG_KEY_7", "a.b"}, {"GIT_CONFIG_VALUE_7", "1"}, {"GIT_CONFIG_KEY_8", "c.d"}, {"GIT_CONFIG_VALUE_8", ""}, {"GIT_TERMINAL_PROMPT", "0"}}},
		{inherited: "-1"}, {inherited: "x"}, {inherited: ""}, {inherited: "1.5"}, {inherited: "99999999999999999999"},
	}
	for _, test := range tests {
		count, got, err := gitConfig(test.inherited, settings)
		if test.want == nil {
			if err == nil || err.Error() != "invalid inherited GIT_CONFIG_COUNT" {
				t.Errorf("gitConfig(%q) = %v, %v", test.inherited, got, err)
			}
		} else if err != nil || !slices.Equal(got, test.want) || count != (setting{"GIT_CONFIG_COUNT", test.count}) {
			t.Errorf("gitConfig(%q) = %v, %v, %v, want %v with the count %s", test.inherited, count, got, err, test.want, test.count)
		}
	}
	if count, got, err := gitConfig("3", nil); err != nil || count.value != "3" || !slices.Equal(got, []setting{{"GIT_TERMINAL_PROMPT", "0"}}) {
		t.Errorf("gitConfig without settings = %v, %v, %v", count, got, err)
	}
}

func TestGitCredential(t *testing.T) {
	const slots = `[{"origin":"https://github.com","path":"/org","password":"tfm_org"},
		{"origin":"https://github.com","path":"/org/private/","password":"tfm_private"},
		{"origin":"https://git.example.com","path":"","password":"tfm_all"},
		{"origin":"https://twice.example.com","path":"","password":"tfm_one"},
		{"origin":"https://twice.example.com","path":"/","password":"tfm_two"}]`
	answer := func(password string) string { return "username=x-access-token\npassword=" + password + "\n" }
	tests := []struct {
		name      string
		operation string
		input     string
		want      string
	}{
		{name: "repository under the path of a slot", operation: "get", input: "protocol=https\nhost=github.com\npath=org/repo.git\n", want: answer("tfm_org")},
		{name: "the path of a slot itself", operation: "get", input: "protocol=https\nhost=github.com\npath=/org\n", want: answer("tfm_org")},
		{name: "path that only starts like a slot's", operation: "get", input: "protocol=https\nhost=github.com\npath=organization/repo.git\n"},
		{name: "two slots cover the repository", operation: "get", input: "protocol=https\nhost=github.com\npath=org/private/repo.git\n"},
		{name: "slot for a whole host", operation: "get", input: "protocol=https\nhost=git.example.com\npath=any/repo.git\n\n", want: answer("tfm_all")},
		{name: "no path", operation: "get", input: "protocol=https\nhost=git.example.com\n", want: answer("tfm_all")},
		{name: "last value of a field counts", operation: "get", input: "host=github.com\nprotocol=https\nhost=git.example.com\nwwwauth[]=Basic realm=\"x=y\"\n", want: answer("tfm_all")},
		{name: "two slots for a whole host", operation: "get", input: "protocol=https\nhost=twice.example.com\npath=a\n"},
		{name: "another protocol", operation: "get", input: "protocol=http\nhost=github.com\npath=org/repo.git\n"},
		{name: "another host", operation: "get", input: "protocol=https\nhost=example.com\npath=org/repo.git\n"},
		{name: "nothing asked", operation: "get", input: ""},
		{name: "store", operation: "store", input: "protocol=https\nhost=github.com\npath=org/repo.git\nusername=x\npassword=y\n"},
		{name: "erase", operation: "erase", input: "protocol=https\nhost=github.com\npath=org/repo.git\n"},
	}
	file := filepath.Join(t.TempDir(), "git-credential.json")
	write(t, file, slots)
	for _, test := range tests {
		for _, source := range [][]string{{"slots", slots}, {"file", file}} {
			t.Run(test.name+" from "+source[0], func(t *testing.T) {
				var out bytes.Buffer
				err := GitCredential(append(source, test.operation), strings.NewReader(test.input), &out)
				if err != nil || out.String() != test.want {
					t.Errorf("GitCredential wrote %q, %v, want %q", out.String(), err, test.want)
				}
			})
		}
	}

	var out bytes.Buffer
	for _, args := range [][]string{nil, {"get"}, {"slots", slots}, {"slots", slots, "get", "more"}, {"file", filepath.Join(t.TempDir(), "missing"), "store"}} {
		if err := GitCredential(args, strings.NewReader("protocol=https\nhost=git.example.com\n"), &out); err != nil || out.Len() != 0 {
			t.Errorf("GitCredential(%q) wrote %q, %v", args, out.String(), err)
		}
	}
	for _, args := range [][]string{{"file", filepath.Join(t.TempDir(), "missing"), "get"}, {"slots", "{", "get"}} {
		if err := GitCredential(args, strings.NewReader("protocol=https\nhost=git.example.com\n"), &out); err == nil || out.Len() != 0 {
			t.Errorf("GitCredential(%q) wrote %q, %v, want an error", args, out.String(), err)
		}
	}
}
