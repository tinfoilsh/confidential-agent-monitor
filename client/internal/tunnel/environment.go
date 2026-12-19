package tunnel

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/tinfoilsh/confidential-agent-monitor/client/agent"
)

const (
	bundleFile   = "ca.pem"
	gitSlotsFile = "git-credential.json"
	// privateFile is the mode of the files that a session writes for its command.
	privateFile = 0o600

	variableGitConfigCount = "GIT_CONFIG_COUNT"
	variableProfile        = "MONITOR_CLIENT_PROFILE"
	variableSession        = "MONITOR_SESSION"
	variableSSHHost        = "MONITOR_SSH_HOST"
	variableSSHConfig      = "MONITOR_SSH_CONFIG"
	variableBundle         = "SSL_CERT_FILE"
	// credentialPrefix begins the variable that names a placeholder after its connection.
	credentialPrefix = "MONITOR_CREDENTIAL_"
	// digestLength is how many hex digits of a digest tell apart credentials that come to one variable.
	digestLength = 12
)

// setting is a name and its value: an environment variable, a header or a setting of Git.
type setting struct{ name, value string }

var (
	// reservedEnv decides what a command runs, trusts and reaches, so no placeholder takes the place of one.
	reservedEnv = []string{
		"PATH", "HOME", "SHELL", "ENV", "BASH_ENV", "ZDOTDIR", "PS1", "PROMPT_COMMAND", "PYTHONPATH",
		"PYTHONHOME", "PYTHONSTARTUP", "NODE_OPTIONS", "SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE",
		"REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "NODE_TLS_REJECT_UNAUTHORIZED", "GIT_SSL_CAINFO", "NIX_SSL_CERT_FILE",
		"JAVAX_NET_SSL_TRUSTSTORE",
		"GIT_SSH", "GIT_SSH_COMMAND", "GIT_ASKPASS", "SSH_ASKPASS", "OPENSSL_CONF", "OPENSSL_MODULES",
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy",
	}
	reservedPrefixes = []string{"MONITOR_", "GIT_CONFIG_", "LD_", "DYLD_"}

	proxyVariables   = []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"}
	noProxyVariables = []string{"NO_PROXY", "no_proxy"}
	bundleVariables  = []string{variableBundle, "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO", "NIX_SSL_CERT_FILE"}
	// enforcedVariables keep Node on the proxy and verifying certificates.
	enforcedVariables = []setting{{"NODE_USE_ENV_PROXY", "1"}, {"NODE_TLS_REJECT_UNAUTHORIZED", "1"}}
	// droppedVariables would turn verification off or keep a tool from the proxy.
	droppedVariables = []string{"GIT_SSL_NO_VERIFY", "GIT_CONFIG_PARAMETERS", "PYTHONHTTPSVERIFY", "REQUEST_METHOD"}

	// systemBundles are where systems keep the CA certificates that their programs trust, which Go cannot list.
	systemBundles = []string{
		"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem",
		"/etc/pki/tls/cacert.pem", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/ssl/cert.pem",
	}

	placeholder = regexp.MustCompile(`^tfm_[A-Za-z0-9_-]+$`)
	identifier  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

	errInvalidCA = errors.New("invalid CA certificate from the Perimeter")
)

// Environment is the complete environment of a command that reaches HTTP connections through this session. selected
// limits it to those connections, profile names the session, and self is the absolute path of this executable.
func (s *Session) Environment(ctx context.Context, selected []string, profile, self string) (map[string]string, error) {
	return s.environment(ctx, selected, profile, self, os.Stderr)
}

func (s *Session) environment(ctx context.Context, selected []string, profile, self string, log io.Writer) (map[string]string, error) {
	roots := systemRoots(s.client.Env)
	listing, err := s.api.Connections(ctx)
	if err != nil {
		return nil, err
	}
	connections := withPlaceholders(listing.Connections)
	var credentialNames []string
	for _, connection := range connections {
		credentialNames = slices.AppendSeq(credentialNames, maps.Keys(connection.Placeholders))
	}
	if len(selected) > 0 {
		var missing []string
		for _, name := range selected {
			if !slices.ContainsFunc(connections, func(c agent.Connection) bool { return c.Name == name }) {
				missing = append(missing, name)
			}
		}
		if len(missing) > 0 {
			slices.Sort(missing)
			return nil, fmt.Errorf("HTTP connections are not accessible: %s", strings.Join(slices.Compact(missing), ", "))
		}
		connections = slices.DeleteFunc(connections, func(c agent.Connection) bool { return !slices.Contains(selected, c.Name) })
	}
	for _, connection := range connections {
		if connection.State == agent.StateReady {
			continue
		}
		if len(selected) > 0 {
			return nil, fmt.Errorf("connection '%s' is not ready; check perimeter connections", connection.Name)
		}
		fmt.Fprintf(log, "perimeter: connection '%s' is not ready; other connections remain available\n", connection.Name)
	}
	placeholders, err := credentialEnvironment(connections)
	if err != nil {
		return nil, err
	}
	s.lock.Lock()
	s.connections = connections
	// Without a selection, the Perimeter chooses among every connection that this identity reaches.
	s.routes = nil
	if len(selected) > 0 {
		s.routes = connections
	}
	s.lock.Unlock()

	// The command gets the CA in a file of its own. Neither the system's nor the user's trust store changes.
	if !x509.NewCertPool().AppendCertsFromPEM([]byte(listing.CA)) {
		return nil, errInvalidCA
	}
	bundle := filepath.Join(s.directory, bundleFile)
	if err := os.WriteFile(bundle, append(roots, listing.CA...), privateFile); err != nil {
		return nil, err
	}
	port, err := s.listen(loopback, anyPort, false, s.proxy)
	if err != nil {
		return nil, err
	}
	proxy := plainScheme + "://" + net.JoinHostPort(loopback, strconv.Itoa(port))

	env := map[string]string{}
	for _, variable := range s.client.Env {
		if name, value, found := strings.Cut(variable, "="); found {
			env[name] = value
		}
	}
	for name := range env {
		if strings.HasPrefix(name, credentialPrefix) {
			delete(env, name)
		}
	}
	// An inherited value goes for every name that stands for a credential, also one that gets no placeholder below.
	for _, name := range credentialNames {
		if !slices.Contains(reservedEnv, name) {
			delete(env, name)
		}
	}
	for _, variable := range placeholders {
		env[variable.name] = variable.value
	}
	for _, name := range proxyVariables {
		env[name] = proxy
	}
	for _, name := range noProxyVariables {
		env[name] = ""
	}
	for _, name := range bundleVariables {
		env[name] = bundle
	}
	for _, variable := range enforcedVariables {
		env[variable.name] = variable.value
	}
	for _, name := range droppedVariables {
		delete(env, name)
	}
	env[variableSession] = s.directory
	env[variableProfile] = cmp.Or(profile, s.client.SSHHost)
	env[variableSSHHost] = s.client.SSHHost
	delete(env, variableSSHConfig)
	if s.client.SSHConfig != "" {
		if env[variableSSHConfig], err = filepath.Abs(s.client.SSHConfig); err != nil {
			return nil, err
		}
	}

	slots := githubSlots(connections)
	data, err := json.Marshal(slots)
	if err != nil {
		return nil, err
	}
	helper := filepath.Join(s.directory, gitSlotsFile)
	if err := os.WriteFile(helper, data, privateFile); err != nil {
		return nil, err
	}
	settings := []setting{{"http.proxy", proxy}, {"http.sslCAInfo", bundle}, {"http.sslVerify", "true"}}
	settings = append(settings, credentialHelper(self, helperFile, helper)...)
	for _, origin := range origins(slots) {
		// Git prefers a setting for a URL to the general ones of http, wherever each comes from.
		for _, general := range []setting{{"proxy", proxy}, {"sslCAInfo", bundle}, {"sslVerify", "true"}, {"extraHeader", ""}} {
			settings = append(settings, setting{"http." + origin + "." + general.name, general.value})
		}
	}
	inherited, found := env[variableGitConfigCount]
	if !found {
		inherited = noGitConfig
	}
	count, variables, err := gitConfig(inherited, append(settings, sshRewrites(slots)...))
	if err != nil {
		return nil, err
	}
	for _, variable := range append(variables, count) {
		env[variable.name] = variable.value
	}
	return env, nil
}

// withPlaceholders keeps the HTTP connections, the only ones that list placeholders.
func withPlaceholders(connections []agent.Connection) []agent.Connection {
	return slices.DeleteFunc(connections, func(c agent.Connection) bool { return c.Placeholders == nil })
}

// systemRoots is the CA certificates that programs trust in the environment env, in PEM, or nothing when it finds
// none.
func systemRoots(env []string) []byte {
	files := systemBundles
	for _, variable := range env {
		if file, found := strings.CutPrefix(variable, variableBundle+"="); found && file != "" {
			files = []string{file}
		}
	}
	for _, file := range files {
		if data, err := os.ReadFile(file); err == nil {
			if len(data) > 0 && data[len(data)-1] != '\n' {
				data = append(data, '\n')
			}
			return data
		}
	}
	return nil
}

// credentialEnvironment gives every placeholder a variable that names its connection, and also the variable that a
// tool reads it from when just one connection has a credential for that variable.
func credentialEnvironment(connections []agent.Connection) ([]setting, error) {
	type credential struct{ connection, variable, value, qualified string }
	var credentials []credential
	var variables []string
	byVariable, byName := map[string][]string{}, map[string]int{}
	sorted := slices.SortedStableFunc(slices.Values(connections), func(a, b agent.Connection) int { return strings.Compare(a.Name, b.Name) })
	for _, connection := range sorted {
		for _, variable := range slices.Sorted(maps.Keys(connection.Placeholders)) {
			value := connection.Placeholders[variable]
			if !placeholder.MatchString(value) {
				return nil, fmt.Errorf("invalid placeholder for %s.%s", connection.Name, variable)
			}
			qualified := credentialPrefix + strings.Map(func(r rune) rune {
				if 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' {
					return r
				}
				return '_'
			}, strings.ToUpper(connection.Name+"_"+variable))
			credentials = append(credentials, credential{connection.Name, variable, value, qualified})
			if byVariable[variable] = append(byVariable[variable], value); len(byVariable[variable]) == 1 {
				variables = append(variables, variable)
			}
			byName[qualified]++
		}
	}
	var env []setting
	taken := map[string]bool{}
	for _, c := range credentials {
		qualified := c.qualified
		if byName[qualified] > 1 {
			sum := sha256.Sum256([]byte("[" + asciiJSON(c.connection) + ", " + asciiJSON(c.variable) + "]"))
			qualified += "_" + strings.ToUpper(hex.EncodeToString(sum[:])[:digestLength])
			for byName[qualified] > 0 || taken[qualified] {
				qualified += "_"
			}
		}
		taken[qualified] = true
		env = append(env, setting{qualified, c.value})
	}
	for _, variable := range variables {
		reserved := slices.Contains(reservedEnv, variable) ||
			slices.ContainsFunc(reservedPrefixes, func(prefix string) bool { return strings.HasPrefix(variable, prefix) })
		if len(byVariable[variable]) == 1 && identifier.MatchString(variable) && !reserved {
			env = append(env, setting{variable, byVariable[variable][0]})
		}
	}
	return env, nil
}

// asciiJSON is text as a JSON string with DEL and every character outside ASCII escaped, the form that the digest
// of a credential's name is taken of.
func asciiJSON(text string) string {
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	encoder.Encode(text)
	var out strings.Builder
	for _, r := range strings.TrimSuffix(encoded.String(), "\n") {
		if r < unicode.MaxASCII {
			out.WriteRune(r)
			continue
		}
		for _, unit := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&out, `\u%04x`, unit)
		}
	}
	return out.String()
}

// Exports is the text of the export lines that give a shell the placeholder of each credential and set up Git's
// credential helper. self is the path of this executable, and gitConfigCount the inherited GIT_CONFIG_COUNT or "".
func Exports(ctx context.Context, api agent.API, self, gitConfigCount string) (string, error) {
	listing, err := api.Connections(ctx)
	if err != nil {
		return "", err
	}
	connections := withPlaceholders(listing.Connections)
	placeholders, err := credentialEnvironment(connections)
	if err != nil {
		return "", err
	}
	slots := githubSlots(connections)
	inline, err := json.Marshal(slots)
	if err != nil {
		return "", err
	}
	settings := append(credentialHelper(self, helperInline, string(inline)), sshRewrites(slots)...)
	count, variables, err := gitConfig(cmp.Or(gitConfigCount, noGitConfig), settings)
	if err != nil {
		return "", err
	}
	var lines []string
	for _, variable := range slices.Concat([]setting{count}, placeholders, variables) {
		lines = append(lines, "export "+variable.name+"="+quote(variable.value))
	}
	return strings.Join(lines, "\n"), nil
}
