package tunnel

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/tinfoilsh/confidential-agent-monitor/client/agent"
)

const (
	// helperCommand is the command of this executable that Git runs as its credential helper.
	helperCommand = "_git-credential"
	// helperFile and helperInline tell the helper where its slots are: in a file, or in the argument itself.
	helperFile   = "file"
	helperInline = "slots"
	helperGet    = "get"
	// helperArguments are the source of the slots, the slots or their file, and Git's operation.
	helperArguments = 3

	githubOrigin  = "https://github.com"
	basicPassword = "password"
	gitUsername   = "x-access-token"
	// noGitConfig is the count of settings that Git inherits when its variable is unset.
	noGitConfig = "0"
)

// gitSlot is a place where the Perimeter puts a credential as the password of Git over HTTPS, and the placeholder
// that Git sends for it.
type gitSlot struct {
	Origin   string `json:"origin"`
	Path     string `json:"path"`
	Password string `json:"password"`
}

func githubSlots(connections []agent.Connection) []gitSlot {
	slots := []gitSlot{}
	for _, connection := range connections {
		for _, slot := range connection.Slots {
			password, listed := connection.Placeholders[slot.Value]
			if slot.Basic == basicPassword && slot.Origin == githubOrigin && listed {
				slots = append(slots, gitSlot{slot.Origin, slot.Path, password})
			}
		}
	}
	return slots
}

func origins(slots []gitSlot) []string {
	var origins []string
	for _, slot := range slots {
		origins = append(origins, slot.Origin)
	}
	slices.Sort(origins)
	return slices.Compact(origins)
}

// sshRewrites has Git reach the host of each slot over HTTPS, where the Perimeter adds its credential, also for a
// remote that is written for SSH.
func sshRewrites(slots []gitSlot) []setting {
	var settings []setting
	for _, origin := range origins(slots) {
		host := ""
		if parsed, err := url.Parse(origin); err == nil {
			host = strings.ToLower(parsed.Hostname())
		}
		settings = append(settings, setting{"url." + origin + "/.insteadOf", "git@" + host + ":"},
			setting{"url." + origin + "/.insteadOf", "ssh://git@" + host + "/"})
	}
	return settings
}

// credentialHelper makes this executable, at the path self, Git's only credential helper. Git adds its operation as
// the last argument.
func credentialHelper(self, source, slots string) []setting {
	return []setting{{"credential.helper", ""},
		{"credential.helper", "!" + quote(self) + " " + helperCommand + " " + source + " " + quote(slots)},
		{"credential.useHttpPath", "true"}}
}

// gitConfig is the variables that add settings to the configuration that Git inherits in such variables, inherited
// being their count, and the variable of the new count.
func gitConfig(inherited string, settings []setting) (count setting, variables []setting, err error) {
	next, err := strconv.Atoi(strings.TrimSpace(inherited))
	if err != nil || next < 0 {
		return count, nil, errors.New("invalid inherited GIT_CONFIG_COUNT")
	}
	for _, added := range settings {
		variables = append(variables, setting{fmt.Sprintf("GIT_CONFIG_KEY_%d", next), added.name},
			setting{fmt.Sprintf("GIT_CONFIG_VALUE_%d", next), added.value})
		next++
	}
	return setting{variableGitConfigCount, strconv.Itoa(next)}, append(variables, setting{"GIT_TERMINAL_PROMPT", "0"}), nil
}

// GitCredential is the credential helper that Environment and Exports set up for Git, with what follows its command
// as args. It answers a request for a repository with the placeholder of the one slot that covers it.
func GitCredential(args []string, stdin io.Reader, stdout io.Writer) error {
	// Git also asks a helper to store and erase. The Perimeter keeps these credentials.
	if len(args) != helperArguments || args[2] != helperGet {
		return nil
	}
	data := []byte(args[1])
	if args[0] == helperFile {
		var err error
		if data, err = os.ReadFile(args[1]); err != nil {
			return err
		}
	}
	var slots []gitSlot
	if err := json.Unmarshal(data, &slots); err != nil {
		return err
	}
	input, err := io.ReadAll(stdin)
	if err != nil {
		return err
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(input), "\n") {
		if name, value, found := strings.Cut(line, "="); found {
			fields[name] = value
		}
	}
	origin := fields["protocol"] + "://" + fields["host"]
	path := "/" + strings.TrimLeft(fields["path"], "/")
	slots = slices.DeleteFunc(slots, func(slot gitSlot) bool {
		return slot.Origin != origin || path != slot.Path && !strings.HasPrefix(path, strings.TrimRight(slot.Path, "/")+"/")
	})
	if len(slots) == 1 {
		_, err = fmt.Fprintf(stdout, "username=%s\npassword=%s\n", gitUsername, slots[0].Password)
	}
	return err
}
