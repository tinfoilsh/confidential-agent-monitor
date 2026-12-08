package session

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"golang.org/x/crypto/ssh"
)

const (
	maxServers = 1024
	maxJumps   = 8
	// A listed server on its own port outranks any host pattern of a general connection.
	serverClaim = 1 << 16
)

// The actions of one server, which a multi-server connection lists under the server's ID.
type serverAction struct {
	key, title string
	effects    []string
}

var serverActions = []serverAction{
	{"files", "Transfer files", []string{"admin", "delete", "read", "write"}},
	{"run", "Run commands", []string{"execute"}},
	{"session", "Set up terminals and send signals", []string{"session"}},
	{"shell", "Open interactive shells", []string{"execute"}},
}

// Server is one host of an OpenSSH client configuration, with the keys known_hosts lists for it.
type Server struct {
	// Name is the first name on the server's Host line; ID is Name as one segment of an action.
	Name, ID string
	// Names are every name on that line, in lower case.
	Names []string
	Host  string
	Port  int
	User  string
	// Jump names the servers to connect through, nearest first.
	Jump []string
	Keys []ssh.PublicKey
	// jumps holds, for each name in Jump, the user and port its ProxyJump entry sets.
	jumps []jumpOverride
}

// A ProxyJump entry written [user@]host[:port] logs in to that host as user on port.
type jumpOverride struct {
	user string
	port int
	// keys are the keys known_hosts lists for the host on port.
	keys []ssh.PublicKey
}

func parseJump(entry string) (user, host string, port int, err error) {
	host = strings.TrimSpace(entry)
	if i := strings.LastIndex(host, "@"); i >= 0 {
		if user, host = host[:i], host[i+1:]; user == "" {
			return "", "", 0, errors.New("empty user")
		}
	}
	raw := ""
	if strings.HasPrefix(host, "[") {
		end := strings.Index(host, "]")
		if end < 0 || (end+1 < len(host) && host[end+1] != ':') {
			return "", "", 0, errors.New("unbalanced brackets")
		}
		host, raw = host[1:end], strings.TrimPrefix(host[end+1:], ":")
	} else if strings.Count(host, ":") == 1 {
		host, raw, _ = strings.Cut(host, ":")
	}
	if raw != "" {
		if port, err = strconv.Atoi(raw); err != nil || port < 1 || port > 65535 {
			return "", "", 0, fmt.Errorf("invalid port %s", raw)
		}
	}
	if host == "" {
		return "", "", 0, errors.New("empty host")
	}
	return user, host, port, nil
}

type configBlock struct {
	patterns []string
	options  map[string]string
}

func wildcard(pattern string) bool { return strings.ContainsAny(pattern, "*?!") }

// OpenSSH matches a host when any pattern matches it and no negated pattern does.
func matchPatterns(patterns []string, host string) bool {
	matched := false
	for _, p := range patterns {
		negated := strings.HasPrefix(p, "!")
		if glob(strings.ToLower(strings.TrimPrefix(p, "!")), host) {
			if negated {
				return false
			}
			matched = true
		}
	}
	return matched
}

// OpenSSH patterns have only * and ?, so a bracketed [host]:port is literal.
func glob(pattern, name string) bool {
	for pattern != "" {
		switch pattern[0] {
		case '*':
			for i := 0; i <= len(name); i++ {
				if glob(pattern[1:], name[i:]) {
					return true
				}
			}
			return false
		case '?':
			if name == "" {
				return false
			}
		default:
			if name == "" || name[0] != pattern[0] {
				return false
			}
		}
		pattern, name = pattern[1:], name[1:]
	}
	return name == ""
}

func configLine(line string) (keyword string, args []string) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", nil
	}
	i := strings.IndexAny(line, " \t=")
	if i < 0 {
		return strings.ToLower(line), nil
	}
	keyword = strings.ToLower(line[:i])
	// As in OpenSSH, a # outside quotes that starts an argument ends the line.
	var arg strings.Builder
	quoted, started := false, false
	flush := func() {
		if started {
			args = append(args, arg.String())
		}
		arg.Reset()
		started = false
	}
	for _, r := range strings.TrimLeft(line[i:], " \t=") {
		switch {
		case r == '"':
			quoted, started = !quoted, true
		case quoted:
			arg.WriteRune(r)
		case r == ' ' || r == '\t':
			flush()
		case r == '#' && !started:
			return keyword, args
		default:
			arg.WriteRune(r)
			started = true
		}
	}
	flush()
	return keyword, args
}

func parseBlocks(source string) ([]configBlock, error) {
	blocks := []configBlock{{patterns: []string{"*"}, options: map[string]string{}}}
	scanner := bufio.NewScanner(strings.NewReader(source))
	for n := 1; scanner.Scan(); n++ {
		keyword, args := configLine(scanner.Text())
		switch {
		case keyword == "":
		case keyword == "match" || keyword == "include":
			return nil, fmt.Errorf("ssh config line %d: %s is not supported", n, keyword)
		case len(args) == 0:
			return nil, fmt.Errorf("ssh config line %d: %s needs a value", n, keyword)
		case keyword == "host":
			blocks = append(blocks, configBlock{patterns: args, options: map[string]string{}})
		default:
			// The first value obtained for an option is the one OpenSSH uses.
			options := blocks[len(blocks)-1].options
			if _, set := options[keyword]; !set {
				options[keyword] = strings.Join(args, " ")
			}
		}
	}
	return blocks, scanner.Err()
}

// ParseServers reads the hosts an OpenSSH client configuration names without wildcards.
// It honors HostName, Port, User and ProxyJump, with wildcard blocks as defaults; other options are ignored.
func ParseServers(source, knownHosts string) ([]*Server, error) {
	blocks, err := parseBlocks(source)
	if err != nil {
		return nil, err
	}
	known, err := parseKnownHosts(knownHosts)
	if err != nil {
		return nil, err
	}
	var servers []*Server
	byName, ids := map[string]*Server{}, map[string]string{}
	for _, b := range blocks {
		var names []string
		for _, p := range b.patterns {
			if name := strings.ToLower(p); !wildcard(p) && byName[name] == nil && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
		if len(names) == 0 {
			continue
		}
		s := &Server{Name: names[0], ID: strings.ReplaceAll(names[0], ".", "-"), Names: names}
		if other, taken := ids[s.ID]; taken {
			return nil, fmt.Errorf("ssh config: hosts %s and %s differ only in dots and dashes", other, s.Name)
		}
		ids[s.ID] = s.Name
		for _, name := range names {
			byName[name] = s
		}
		servers = append(servers, s)
	}
	switch {
	case len(servers) == 0:
		return nil, errors.New("ssh config names no host")
	case len(servers) > maxServers:
		return nil, fmt.Errorf("ssh config names %d hosts; the limit is %d", len(servers), maxServers)
	}
	var unknown []string
	for _, s := range servers {
		options := map[string]string{}
		for _, b := range blocks {
			if matchPatterns(b.patterns, s.Name) {
				for keyword, value := range b.options {
					if _, set := options[keyword]; !set {
						options[keyword] = value
					}
				}
			}
		}
		if command := options["proxycommand"]; command != "" && command != "none" {
			return nil, fmt.Errorf("ssh config: host %s uses ProxyCommand, which is not supported; use ProxyJump", s.Name)
		}
		s.Host = strings.ReplaceAll(cmp.Or(options["hostname"], s.Name), "%h", s.Name)
		s.User, s.Port = options["user"], sshPort
		if s.User == "" {
			return nil, fmt.Errorf("ssh config: host %s needs a User", s.Name)
		}
		if raw, set := options["port"]; set {
			if s.Port, err = strconv.Atoi(raw); err != nil || s.Port < 1 || s.Port > 65535 {
				return nil, fmt.Errorf("ssh config: host %s has invalid Port %s", s.Name, raw)
			}
		}
		if jump := options["proxyjump"]; jump != "" && jump != "none" {
			for _, hop := range strings.Split(jump, ",") {
				user, host, port, err := parseJump(hop)
				if err != nil {
					return nil, fmt.Errorf("ssh config: host %s has invalid ProxyJump %s: %w", s.Name, strings.TrimSpace(hop), err)
				}
				via := byName[strings.ToLower(host)]
				if via == nil {
					return nil, fmt.Errorf("ssh config: host %s jumps through %s, which is not a host of this configuration", s.Name, host)
				}
				s.Jump = append(s.Jump, via.Name)
				s.jumps = append(s.jumps, jumpOverride{user: user, port: port})
			}
		}
		if s.Keys = known.keys(s); len(s.Keys) == 0 {
			unknown = append(unknown, s.Name)
		}
	}
	if len(unknown) != 0 {
		return nil, fmt.Errorf("known hosts lists no key for %s", strings.Join(unknown, ", "))
	}
	// A hop on another port is vouched for only by a key listed for that port.
	for _, s := range servers {
		for i, name := range s.Jump {
			if o := &s.jumps[i]; o.port != 0 && o.port != byName[name].Port {
				at := *byName[name]
				at.Port = o.port
				if o.keys = known.keys(&at); len(o.keys) == 0 {
					return nil, fmt.Errorf("known hosts lists no key for %s on port %d, which %s jumps through", name, o.port, s.Name)
				}
			}
		}
	}
	for _, s := range servers {
		if _, err := route(byName, s, nil); err != nil {
			return nil, err
		}
	}
	return servers, nil
}

// route lists the servers to connect through to reach s, first hop first, ending with s itself.
func route(byName map[string]*Server, s *Server, seen []string) ([]*Server, error) {
	if slices.Contains(seen, s.Name) || len(seen) > maxJumps {
		return nil, fmt.Errorf("ssh config: host %s jumps through itself or more than %d hosts", seen[0], maxJumps)
	}
	seen = append(seen, s.Name)
	var hops []*Server
	for i, name := range s.Jump {
		via, err := route(byName, byName[name], seen)
		if err != nil {
			return nil, err
		}
		if o := s.jumps[i]; o.user != "" || o.keys != nil {
			at := *via[len(via)-1]
			at.User = cmp.Or(o.user, at.User)
			if o.keys != nil {
				at.Port, at.Keys = o.port, o.keys
			}
			via[len(via)-1] = &at
		}
		hops = append(hops, via...)
	}
	return append(hops, s), nil
}

type knownHost struct {
	hosts []string
	key   ssh.PublicKey
}

type knownHosts []knownHost

func parseKnownHosts(source string) (knownHosts, error) {
	var known knownHosts
	for rest := []byte(source); ; {
		marker, hosts, key, _, next, err := ssh.ParseKnownHosts(rest)
		if errors.Is(err, io.EOF) {
			return known, nil
		}
		if err != nil {
			return nil, fmt.Errorf("known hosts: %w", err)
		}
		if marker != "" {
			return nil, fmt.Errorf("known hosts: @%s lines are not supported", marker)
		}
		known, rest = append(known, knownHost{hosts, key}), next
	}
}

// A hashed entry is |1|salt|HMAC-SHA1(salt, host), each in base64.
func matchHashed(entry, host string) bool {
	parts := strings.Split(entry, "|")
	if len(parts) != 4 || parts[1] != "1" {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(parts[2])
	sum, err2 := base64.StdEncoding.DecodeString(parts[3])
	if err != nil || err2 != nil {
		return false
	}
	mac := hmac.New(sha1.New, salt)
	mac.Write([]byte(host))
	return hmac.Equal(mac.Sum(nil), sum)
}

// A server on another port is listed as [host]:port only, so a key for port 22 never vouches for it.
func (k knownHosts) keys(s *Server) []ssh.PublicKey {
	var keys []ssh.PublicKey
	for _, name := range append([]string{strings.ToLower(s.Host)}, s.Names...) {
		if s.Port != sshPort {
			name = "[" + name + "]:" + strconv.Itoa(s.Port)
		}
		for _, line := range k {
			matched := matchPatterns(line.hosts, name)
			for _, entry := range line.hosts {
				matched = matched || strings.HasPrefix(entry, "|") && matchHashed(entry, name)
			}
			if matched && !slices.ContainsFunc(keys, func(have ssh.PublicKey) bool { return bytes.Equal(have.Marshal(), line.key.Marshal()) }) {
				keys = append(keys, line.key)
			}
		}
	}
	return keys
}

func serverNames(servers []*Server) map[string]*Server {
	names := map[string]*Server{}
	for _, s := range servers {
		for _, name := range s.Names {
			names[name] = s
		}
	}
	return names
}

// Claim takes a stream to a listed server's own name or address, so SSH to it never falls to a general connection.
func (t *SSH) Claim(target connector.Target) int {
	if s := t.serverAt(target); s != nil {
		return serverClaim + len(s.Name)
	}
	return -1
}

func (t *SSH) serverAt(target connector.Target) *Server {
	host := strings.ToLower(strings.TrimSuffix(target.Host, "."))
	if host == "" {
		return nil
	}
	if s := t.names[host]; s != nil && uint32(s.Port) == target.Port {
		return s
	}
	for _, s := range t.servers {
		if strings.ToLower(s.Host) == host && uint32(s.Port) == target.Port {
			return s
		}
	}
	return nil
}

// A stream addressed to a server finds it by that address; one addressed to the connection names the server as its SSH user.
func (t *SSH) selectServer(target connector.Target, user string) (*Server, error) {
	if s := t.serverAt(target); s != nil {
		return s, nil
	}
	if target.Host == "" {
		if s := t.names[strings.ToLower(user)]; s != nil {
			return s, nil
		}
		if len(t.servers) == 1 {
			return t.servers[0], nil
		}
	}
	return nil, fmt.Errorf("name one of this connection's servers as the SSH user, such as %s@<connection>.perimeter", t.servers[0].Name)
}

// Operations lists each server and its actions, so access can be set for one server or one of its actions.
func (t *SSH) Operations() map[string]facts.Observation {
	if len(t.servers) == 0 {
		return nil
	}
	ops := map[string]facts.Observation{}
	for _, s := range t.servers {
		title := s.User + "@" + s.Host
		if s.Name != strings.ToLower(s.Host) {
			title = s.Name + " (" + title + ")"
		}
		ops[s.ID] = facts.Observation{Operation: &facts.Operation{ID: s.ID, Action: s.ID}, Title: title}
		for _, a := range serverActions {
			id := s.ID + "." + a.key
			ops[id] = facts.Observation{Operation: &facts.Operation{ID: id, Action: id, Effects: a.effects}, Title: a.title}
		}
	}
	return ops
}
