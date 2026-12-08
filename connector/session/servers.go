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
	"hash"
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
	// A listed server on its own port outranks any host pattern of a general connection; no policy holds a pattern this long.
	serverClaim = 1 << 30
)

// Logging in to a server is a session on it.
var connectEffects = []string{"session"}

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
// Each part between two * is found once, leftmost, so a match takes time in proportion to the name.
func glob(pattern, name string) bool {
	parts := strings.Split(pattern, "*")
	first, last := parts[0], parts[len(parts)-1]
	if len(parts) == 1 {
		return len(name) == len(first) && startsWith(name, first)
	}
	if len(name) < len(first)+len(last) || !startsWith(name, first) || !startsWith(name[len(name)-len(last):], last) {
		return false
	}
	name = name[len(first) : len(name)-len(last)]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(name, part)
		if i < 0 {
			return false
		}
		name = name[i+len(part):]
	}
	return true
}

func startsWith(name, part string) bool {
	if len(name) < len(part) {
		return false
	}
	for i := range len(part) {
		if part[i] != '?' && part[i] != name[i] {
			return false
		}
	}
	return true
}

// A ? between two * would have to be searched for at every position, so a pattern with one is refused.
func searched(pattern string) bool {
	first, last := strings.Index(pattern, "*"), strings.LastIndex(pattern, "*")
	return first >= 0 && strings.Contains(pattern[first:last], "?")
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
		case keyword == "host" && (len(args) > maxServers || slices.ContainsFunc(args, searched)):
			return nil, fmt.Errorf("ssh config line %d: Host takes up to %d patterns, none with a ? between two *", n, maxServers)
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
	case len(byName) > maxServers:
		return nil, fmt.Errorf("ssh config names %d hosts; the limit is %d", len(byName), maxServers)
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
			if strings.Count(jump, ",") >= maxJumps {
				return nil, fmt.Errorf("ssh config: host %s lists more than %d ProxyJump hosts", s.Name, maxJumps)
			}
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
	ports := map[string]map[int][]ssh.PublicKey{}
	for _, s := range servers {
		for i, name := range s.Jump {
			if o := &s.jumps[i]; o.port != 0 && o.port != byName[name].Port {
				keys, looked := ports[name][o.port]
				if !looked {
					if len(ports[name]) == maxJumps {
						return nil, fmt.Errorf("ssh config: host %s is jumped through on more than %d ports", name, maxJumps)
					}
					at := *byName[name]
					at.Port = o.port
					keys = known.keys(&at)
					if ports[name] == nil {
						ports[name] = map[int][]ssh.PublicKey{}
					}
					ports[name][o.port] = keys
				}
				if o.keys = keys; len(o.keys) == 0 {
					return nil, fmt.Errorf("known hosts lists no key for %s on port %d, which %s jumps through", name, o.port, s.Name)
				}
			}
		}
	}
	for _, s := range servers {
		if _, err := route(byName, s); err != nil {
			return nil, err
		}
	}
	return servers, nil
}

// route lists the servers to connect through to reach s, first hop first, ending with s itself.
// As in OpenSSH, only the first host of a ProxyJump list is reached through its own ProxyJump.
func route(byName map[string]*Server, s *Server) ([]*Server, error) {
	hops := []*Server{s}
	for at := s; len(at.Jump) != 0; at = byName[at.Jump[0]] {
		if len(hops)+len(at.Jump) > maxJumps+1 {
			return nil, fmt.Errorf("ssh config: host %s jumps through itself or more than %d hosts", s.Name, maxJumps)
		}
		via := make([]*Server, len(at.Jump))
		for i, name := range at.Jump {
			via[i] = byName[name]
			if o := at.jumps[i]; o.user != "" || o.keys != nil {
				hop := *via[i]
				hop.User = cmp.Or(o.user, hop.User)
				if o.keys != nil {
					hop.Port, hop.Keys = o.port, o.keys
				}
				via[i] = &hop
			}
		}
		hops = append(via, hops...)
	}
	return hops, nil
}

type knownHost struct {
	hosts  []string
	hashed []hashedHost
	key    ssh.PublicKey
}

// A hashed entry is |1|salt|HMAC-SHA1(salt, host), each in base64.
type hashedHost struct {
	mac hash.Hash
	sum []byte
}

func (h hashedHost) matches(host string) bool {
	h.mac.Reset()
	h.mac.Write([]byte(host))
	return hmac.Equal(h.mac.Sum(nil), h.sum)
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
		line := knownHost{key: key}
		for _, entry := range hosts {
			parts := strings.Split(entry, "|")
			switch {
			case searched(entry):
				return nil, fmt.Errorf("known hosts: pattern %s has a ? between two *, which is not supported", entry)
			case len(parts) != 4 || parts[0] != "" || parts[1] != "1":
				line.hosts = append(line.hosts, entry)
			default:
				salt, err := base64.StdEncoding.DecodeString(parts[2])
				sum, err2 := base64.StdEncoding.DecodeString(parts[3])
				if err == nil && err2 == nil {
					line.hashed = append(line.hashed, hashedHost{hmac.New(sha1.New, salt), sum})
				}
			}
		}
		known, rest = append(known, line), next
	}
}

// A server on another port is listed as [host]:port only, so a key for port 22 never vouches for it.
func (k knownHosts) keys(s *Server) []ssh.PublicKey {
	var keys []ssh.PublicKey
	for _, name := range slices.Compact(append([]string{strings.ToLower(s.Host)}, s.Names...)) {
		if s.Port != sshPort {
			name = "[" + name + "]:" + strconv.Itoa(s.Port)
		}
		for _, line := range k {
			matched := matchPatterns(line.hosts, name) || slices.ContainsFunc(line.hashed, func(h hashedHost) bool { return h.matches(name) })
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
	if at := t.serversAt(target); len(at) != 0 {
		return serverClaim + len(at[0].Name)
	}
	return -1
}

// serversAt lists the server of that name, or else every server at that address.
func (t *SSH) serversAt(target connector.Target) []*Server {
	host := strings.ToLower(strings.TrimSuffix(target.Host, "."))
	if host == "" {
		return nil
	}
	if s := t.names[host]; s != nil && uint32(s.Port) == target.Port {
		return []*Server{s}
	}
	var at []*Server
	for _, s := range t.servers {
		if strings.ToLower(s.Host) == host && uint32(s.Port) == target.Port {
			at = append(at, s)
		}
	}
	return at
}

// A stream addressed to a server finds it by that address; one addressed to the connection, or to an address servers share, names the server as its SSH user.
func (t *SSH) selectServer(target connector.Target, user string) (*Server, error) {
	at := t.serversAt(target)
	if target.Host == "" {
		at = t.servers
	}
	if len(at) == 1 {
		return at[0], nil
	}
	if s := t.names[strings.ToLower(user)]; s != nil && slices.Contains(at, s) {
		return s, nil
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
		ops[s.ID] = facts.Observation{Operation: &facts.Operation{ID: s.ID, Action: s.ID, Effects: connectEffects}, Title: title}
		for _, a := range serverActions {
			id := s.ID + "." + a.key
			ops[id] = facts.Observation{Operation: &facts.Operation{ID: id, Action: id, Effects: a.effects}, Title: a.title}
		}
	}
	return ops
}

// connect is logging in to the server, which its access decides before the Perimeter dials it.
func (s *Server) connect() facts.Observation {
	return facts.Observation{Operation: &facts.Operation{Action: s.ID, Effects: connectEffects}, Title: "Connect to " + s.Name, Parameters: map[string]any{"host": s.Name}}
}
