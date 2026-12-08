package connections

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/kevinburke/ssh_config"
	"github.com/tinfoilsh/confidential-agent-monitor/connector/ssh"
	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const maxJumps = 8

// Include would read the Perimeter's own files, and Match is beyond what the config is read with.
var unsupportedDirective = regexp.MustCompile(`(?im)^\s*(include|match)[\s=]`)

type importer struct {
	config *ssh_config.Config
	known  []knownHost
}

type knownHost struct {
	patterns []string
	key      gossh.PublicKey
}

// ImportSSHConfig makes an SSH connection's setup for each host an OpenSSH client configuration names, pinned to the key known_hosts lists for it.
func ImportSSHConfig(source, knownHosts string) (map[string]*ssh.SSH, error) {
	if unsupportedDirective.MatchString(source) {
		return nil, errors.New("ssh config: Include and Match are not supported")
	}
	config, err := ssh_config.DecodeBytes([]byte(source))
	if err != nil {
		return nil, err
	}
	im := importer{config: config}
	if im.known, err = parseKnownHosts(knownHosts); err != nil {
		return nil, err
	}
	servers := map[string]*ssh.SSH{}
	for _, host := range config.Hosts {
		for _, pattern := range host.Patterns {
			alias := pattern.String()
			if strings.ContainsAny(alias, "*?!") || servers[alias] != nil {
				continue
			}
			if servers[alias], err = im.server(alias, "", 0, 0); err != nil {
				return nil, err
			}
		}
	}
	if len(servers) == 0 {
		return nil, errors.New("ssh config names no host")
	}
	return servers, nil
}

// server is how OpenSSH reaches alias, with the user and port a ProxyJump entry names in place of the config's.
func (im importer) server(alias, user string, port, depth int) (*ssh.SSH, error) {
	if depth > maxJumps {
		return nil, fmt.Errorf("ssh config: %s jumps through more than %d hosts", alias, maxJumps)
	}
	get := func(key string) string {
		value, _ := im.config.Get(alias, key)
		return value
	}
	if command := get("ProxyCommand"); command != "" && command != "none" {
		return nil, fmt.Errorf("ssh config: %s uses ProxyCommand; use ProxyJump", alias)
	}
	s := &ssh.SSH{Host: strings.ReplaceAll(cmp.Or(get("HostName"), alias), "%h", alias), Port: port, User: cmp.Or(user, get("User"))}
	if s.User == "" {
		return nil, fmt.Errorf("ssh config: %s needs a User", alias)
	}
	if s.Port == 0 {
		var err error
		if s.Port, err = strconv.Atoi(cmp.Or(get("Port"), ssh_config.Default("Port"))); err != nil {
			return nil, fmt.Errorf("ssh config: %s has an invalid Port", alias)
		}
	}
	name := knownhosts.Normalize(net.JoinHostPort(strings.ToLower(s.Host), strconv.Itoa(s.Port)))
	if s.HostKey = im.hostKey(name); s.HostKey == "" {
		return nil, fmt.Errorf("known hosts lists no key for %s", name)
	}
	jump := get("ProxyJump")
	if jump == "" || jump == "none" {
		return s, nil
	}
	for i, hop := range strings.Split(jump, ",") {
		user, host, port, err := parseHop(hop)
		if err != nil {
			return nil, fmt.Errorf("ssh config: %s has an invalid ProxyJump: %w", alias, err)
		}
		via, err := im.server(host, user, port, depth+1)
		if err != nil {
			return nil, err
		}
		// As in OpenSSH, each later host of a ProxyJump list is reached through the ones before it.
		if i > 0 {
			via.Jump = s.Jump
		}
		s.Jump = via
	}
	return s, nil
}

// A ProxyJump entry is [user@]host[:port].
func parseHop(hop string) (user, host string, port int, err error) {
	host = strings.TrimSpace(hop)
	if i := strings.LastIndex(host, "@"); i >= 0 {
		user, host = host[:i], host[i+1:]
	}
	if h, p, split := net.SplitHostPort(host); split == nil {
		if port, err = strconv.Atoi(p); err != nil {
			return "", "", 0, fmt.Errorf("port %s", p)
		}
		host = h
	}
	if host == "" {
		return "", "", 0, errors.New("no host")
	}
	return user, host, port, nil
}

func parseKnownHosts(source string) ([]knownHost, error) {
	var known []knownHost
	// A line the Perimeter cannot read, such as an ssh-mldsa44-ed25519 host key, is skipped for the host's other keys.
	for line := range strings.Lines(source) {
		marker, patterns, key, _, _, err := gossh.ParseKnownHosts([]byte(line))
		if marker != "" {
			return nil, fmt.Errorf("known hosts: @%s lines are not supported", marker)
		}
		if err == nil {
			known = append(known, knownHost{patterns, key})
		}
	}
	return known, nil
}

// hostKey is the first key known_hosts lists for name, as an authorized_keys line.
func (im importer) hostKey(name string) string {
	for _, k := range im.known {
		for _, pattern := range k.patterns {
			if pattern == name || hashed(pattern, name) {
				return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(k.key)))
			}
		}
	}
	return ""
}

// A hashed known_hosts entry is |1|salt|HMAC-SHA1(salt, name), each part in base64.
func hashed(entry, name string) bool {
	encoded, found := strings.CutPrefix(entry, "|1|")
	salt64, sum64, ok := strings.Cut(encoded, "|")
	salt, err := base64.StdEncoding.DecodeString(salt64)
	sum, err2 := base64.StdEncoding.DecodeString(sum64)
	if !found || !ok || err != nil || err2 != nil {
		return false
	}
	mac := hmac.New(sha1.New, salt)
	mac.Write([]byte(name))
	return hmac.Equal(mac.Sum(nil), sum)
}
