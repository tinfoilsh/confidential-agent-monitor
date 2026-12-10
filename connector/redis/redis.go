package redis

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/tidwall/redcon"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
)

const (
	redisPort = "6379"
	// replyText is how much of a reply's text the connector keeps to tell what the reply answers.
	replyText = 64
)

var containerCommands = []string{
	"ACL", "CLIENT", "CLUSTER", "COMMAND", "CONFIG", "FUNCTION", "LATENCY", "MEMORY",
	"MODULE", "OBJECT", "PUBSUB", "SCRIPT", "SLOWLOG", "XGROUP", "XINFO",
}

var subscribeCommands = []string{"SUBSCRIBE", "PSUBSCRIBE", "SSUBSCRIBE"}

// The subscribe command whose channels each unsubscribe command ends.
var unsubscribeCommands = map[string]string{"UNSUBSCRIBE": "SUBSCRIBE", "PUNSUBSCRIBE": "PSUBSCRIBE", "SUNSUBSCRIBE": "SSUBSCRIBE"}

// The connector matches replies to commands in order, which these commands break.
var unsupportedCommands = []string{"CLIENT|REPLY", "SYNC", "PSYNC"}

var messageKinds = []string{"message", "pmessage", "smessage"}

var monitorLine = regexp.MustCompile(`^[0-9]+\.[0-9]+ \[`)

type Redis struct {
	RawURL string `json:"url"`
	User   string `json:"user"`
	url    *url.URL
}

func Parse(config json.RawMessage) (*Redis, error) {
	r := new(Redis)
	if err := facts.DecodeNumbers(config, r); err != nil {
		return nil, err
	}
	u, err := url.Parse(r.RawURL)
	switch {
	case err != nil:
		return nil, err
	case u.Scheme == "" || u.Host == "":
		return nil, errors.New("destination requires a URL with a scheme and host")
	}
	if _, set := u.User.Password(); set || u.Query().Has("password") {
		return nil, errors.New("put the password in the connection's password credential, not the URL")
	}
	if u.Scheme != "rediss" {
		return nil, errors.New("Redis requires a rediss:// URL to protect credentials with TLS")
	}
	if r.User != "" {
		u.User = url.User(r.User)
	}
	r.url = u
	return r, nil
}

func (r *Redis) Hosts() []string { return []string{r.url.Hostname()} }

func (r *Redis) Handler(dial func(ctx context.Context, network, address string) (net.Conn, error), password func(context.Context) (string, error)) connector.Serve {
	return func(ctx context.Context, s net.Conn, _ string, _ connector.Target, gate connector.Gate) {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		u := r.url
		address := u.Host
		if u.Port() == "" {
			address = net.JoinHostPort(u.Hostname(), redisPort)
		}
		raw, err := dial(ctx, "tcp", address)
		if err != nil {
			log.Printf("redis: %v", err)
			return
		}
		up := tls.Client(raw, &tls.Config{ServerName: u.Hostname()})
		stop := context.AfterFunc(ctx, func() { up.Close() })
		defer func() { stop(); up.Close() }()
		if err := up.HandshakeContext(ctx); err != nil {
			log.Printf("redis: %v", err)
			return
		}
		user := u.User.Username()
		pass, err := password(ctx)
		if err != nil {
			log.Printf("credential: %v", err)
			return
		}
		replies := bufio.NewReader(up)
		if pass != "" {
			if _, err := up.Write(encode(authArgs(user, pass))); err != nil {
				return
			}
			line, err := replies.ReadString('\n')
			if err != nil || !strings.HasPrefix(line, "+") {
				log.Printf("redis upstream refused the stored credential: %q %v", line, err)
				return
			}
		}
		state := &session{subscribed: subscriptions{}}
		pumped := make(chan struct{})
		go func() {
			defer close(pumped)
			defer func() { cancel(); s.Close() }()
			out := bufio.NewWriter(s)
			for {
				next, err := replies.Peek(1)
				if err != nil {
					return
				}
				w, refusal := io.Writer(out), state.refusal(next[0])
				if refusal != "" {
					w = io.Discard
				}
				kind, text, err := relay(w, replies)
				if err == nil && refusal != "" {
					_, err = out.Write(redcon.AppendError(nil, refusal))
				}
				if err == nil {
					err = out.Flush()
				}
				if err != nil {
					return
				}
				if !state.answer(kind, text) {
					log.Printf("redis: the server sent a %q reply that answers no command", kind)
					return
				}
			}
		}()
		defer func() { cancel(); s.Close(); <-pumped }()
		commands := redcon.NewReader(s)
		transaction := false
		for {
			cmd, err := commands.ReadCommand()
			if err != nil {
				return
			}
			args := make([]string, len(cmd.Args))
			for i, arg := range cmd.Args {
				args[i] = string(arg)
			}
			command := commandName(args)
			r := &request{command: command}
			op, release := context.WithCancel(ctx)
			switch {
			case slices.Contains(unsupportedCommands, command):
				err = fmt.Errorf("%s is not supported", command)
			// EXEC answers a transaction's commands in one reply the connector does not look inside.
			case transaction && (r.subscribing() || command == "CLIENT|TRACKING"):
				err = fmt.Errorf("%s is not supported in a transaction", command)
			// The server writes what it monitors into the middle of the connection's own EXEC reply.
			case (command == "MONITOR" || command == "MULTI") && state.monitoring():
				err = fmt.Errorf("%s is not supported while the connection monitors the server", command)
			default:
				err = gate(op, facts.Capture((&RedisFacts{Command: command, Argv: args}).Describe(), nil))
			}
			out := cmd.Raw
			if err != nil {
				release()
				// The server refuses a command it does not know, aborting any transaction like a refusal of its own would, and the connector answers in its place.
				r, out = &request{refusal: "ERR " + err.Error()}, encode([][]byte{[]byte(rand.Text())})
			} else {
				// EXEC ends a transaction even when the server refuses it, DISCARD and RESET only when they run.
				transaction = command == "MULTI" || transaction && command != "EXEC" && !(len(args) == 1 && (command == "DISCARD" || command == "RESET"))
				if r.subscribing() || command == "CLIENT|TRACKING" {
					r.args = args
				}
				if pass != "" {
					if args, ok := reauthorize(cmd.Args, user, pass); ok {
						out = encode(args)
					}
				}
			}
			r.release = release
			state.send(r)
			if _, err := up.Write(out); err != nil {
				return
			}
		}
	}
}

// session matches the server's replies to the commands sent, in order, and holds each command's approval for as long as the server acts on it.
type session struct {
	mu         sync.Mutex
	sent       []*request
	subscribed subscriptions
	// queued holds the approvals of commands a transaction runs at EXEC. Once the server has refused a command in the transaction, EXEC runs none, and later commands are not queued.
	queued            []func()
	doomed            bool
	monitor, tracking func()
}

type request struct {
	command   string
	args      []string
	release   func()
	refusal   string
	confirmed int
}

func (r *request) subscribing() bool {
	_, unsubscribing := unsubscribeCommands[r.command]
	return unsubscribing || slices.Contains(subscribeCommands, r.command)
}

// confirmations is how many replies the server sends a subscribe or unsubscribe command: one per channel, or per channel subscribed when it names none.
func (r *request) confirmations(subscribed subscriptions) int {
	kind, ok := unsubscribeCommands[r.command]
	if len(r.args) > 1 || !ok {
		return len(r.args) - 1
	}
	n := 0
	for key := range subscribed {
		if key.kind == kind {
			n++
		}
	}
	return max(1, n)
}

func (s *session) send(r *request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, r)
}

func (s *session) monitoring() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.monitor != nil || slices.ContainsFunc(s.sent, func(r *request) bool { return r.command == "MONITOR" })
}

// refusal is the connector's answer in place of a reply of this type, when the reply is the server refusing a command the connector sent instead of a refused one.
func (s *session) refusal(kind byte) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if kind != '-' || len(s.sent) == 0 {
		return ""
	}
	return s.sent[0].refusal
}

// answer applies one reply to the oldest command waiting for it, and reports false when the reply answers none.
func (s *session) answer(kind byte, text string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	var head *request
	if len(s.sent) > 0 {
		head = s.sent[0]
	}
	confirms := head != nil && head.subscribing() && (kind == '*' || kind == '>') && strings.EqualFold(text, head.command)
	switch {
	case kind == '>' && !confirms, kind == '*' && len(s.subscribed) > 0 && slices.Contains(messageKinds, text), kind == '+' && s.monitor != nil && monitorLine.MatchString(text):
		return true
	case head == nil, head.subscribing() && !confirms && kind != '-':
		return false
	case confirms:
		if head.confirmed++; head.confirmed < head.confirmations(s.subscribed) {
			return true
		}
	}
	s.sent = s.sent[1:]
	switch command := head.command; {
	case confirms:
		if kind, unsubscribing := unsubscribeCommands[command]; unsubscribing {
			s.subscribed.remove(kind, head.args[1:])
			head.release()
		} else {
			s.subscribed.add(command, head.args[1:], head.release)
		}
	case kind == '+' && text == "QUEUED":
		if s.doomed {
			head.release()
		} else {
			s.queued = append(s.queued, head.release)
		}
	case command == "EXEC", kind == '+' && (command == "DISCARD" || command == "RESET"):
		ends := append(s.queued, head.release)
		s.queued = nil
		if command == "RESET" {
			for key := range s.subscribed {
				s.subscribed.drop(key)
			}
			ends = append(ends, s.monitor, s.tracking)
			s.monitor, s.tracking = nil, nil
		}
		for _, end := range ends {
			if end != nil {
				end()
			}
		}
	case kind == '-':
		// A nested MULTI or a WATCH inside one fails without aborting the transaction.
		s.doomed = s.doomed || command != "MULTI" && command != "WATCH"
		head.release()
	case command == "MULTI":
		s.doomed = false
		head.release()
	case command == "MONITOR":
		s.monitor = head.release
	case command == "CLIENT|TRACKING":
		if s.tracking != nil {
			s.tracking()
		}
		s.tracking = nil
		if strings.EqualFold(head.args[2], "on") {
			s.tracking = head.release
		} else {
			head.release()
		}
	default:
		head.release()
	}
	return true
}

// relay copies one reply from r to w and returns its type with the start of its text, or of its first element's when that is a string.
func relay(w io.Writer, r *bufio.Reader) (kind byte, text string, err error) {
	for i, values := 0, 1; i < values; i++ {
		var line []byte
		for more := true; more; {
			chunk, err := r.ReadSlice('\n')
			if more = err == bufio.ErrBufferFull; err != nil && !more {
				return 0, "", err
			}
			line = append(line, chunk[:min(len(chunk), replyText-len(line))]...)
			if _, err := w.Write(chunk); err != nil {
				return 0, "", err
			}
		}
		t, s := line[0], strings.TrimSuffix(string(line[1:]), "\r\n")
		switch t {
		case '$', '=', '!', '*', '>', '~', '%', '|':
			n, err := strconv.Atoi(s)
			if err != nil {
				return 0, "", err
			}
			s = ""
			switch {
			case n < 0:
			case t == '*' || t == '>' || t == '~':
				values += n
			case t == '%':
				values += 2 * n
			case t == '|':
				// An attribute map comes before the value it describes.
				values += 2*n + 1
			case n > replyText:
				if _, err := io.CopyN(w, r, int64(n)+2); err != nil {
					return 0, "", err
				}
			default:
				body := make([]byte, n+2)
				if _, err := io.ReadFull(r, body); err != nil {
					return 0, "", err
				}
				if _, err := w.Write(body); err != nil {
					return 0, "", err
				}
				s = string(body[:n])
			}
		}
		switch {
		case i == 0:
			kind, text = t, s
		case i == 1 && (t == '$' || t == '+'):
			text = s
		}
	}
	return kind, text, nil
}

// subscriptions holds each subscribe command's operation until all of its channels are unsubscribed.
type subscriptions map[channelKey]*subscription

type channelKey struct{ kind, name string }

type subscription struct {
	channels int
	end      context.CancelFunc
}

func (s subscriptions) add(kind string, channels []string, end context.CancelFunc) {
	sub := &subscription{end: end}
	for _, name := range channels {
		if key := (channelKey{kind, name}); s[key] != sub {
			s.drop(key)
			s[key] = sub
			sub.channels++
		}
	}
	if sub.channels == 0 {
		end()
	}
}

func (s subscriptions) remove(kind string, channels []string) {
	for _, name := range channels {
		s.drop(channelKey{kind, name})
	}
	if len(channels) == 0 {
		for key := range s {
			if key.kind == kind {
				s.drop(key)
			}
		}
	}
}

func (s subscriptions) drop(key channelKey) {
	if sub := s[key]; sub != nil {
		delete(s, key)
		sub.channels--
		if sub.channels == 0 {
			sub.end()
		}
	}
}

func commandName(argv []string) string {
	switch {
	case len(argv) > 1 && slices.Contains(containerCommands, strings.ToUpper(argv[0])):
		return strings.ToUpper(argv[0] + "|" + argv[1])
	}
	return strings.ToUpper(argv[0])
}

func reauthorize(args [][]byte, user, pass string) ([][]byte, bool) {
	switch strings.ToUpper(string(args[0])) {
	case "AUTH":
		return authArgs(user, pass), true
	case "HELLO":
		if user == "" {
			user = "default"
		}
		for i := range args {
			if strings.EqualFold(string(args[i]), "AUTH") && i+2 < len(args) {
				args[i+1], args[i+2] = []byte(user), []byte(pass)
				return args, true
			}
		}
	}
	return nil, false
}

func authArgs(user, pass string) [][]byte {
	if user == "" {
		return [][]byte{[]byte("AUTH"), []byte(pass)}
	}
	return [][]byte{[]byte("AUTH"), []byte(user), []byte(pass)}
}

func encode(args [][]byte) []byte {
	out := redcon.AppendArray(nil, len(args))
	for _, arg := range args {
		out = redcon.AppendBulk(out, arg)
	}
	return out
}

func (v *RedisFacts) Describe() facts.Observation {
	details := Details{Redis: v}
	action := "write"
	if slices.Contains(redisReads, v.Command) {
		action = "read"
	}
	if v.Command == "PUBLISH" || v.Command == "SPUBLISH" {
		action = "publish"
	}
	return facts.Observation{Operation: &facts.Operation{Action: action}, Title: strings.Join(v.Argv[:min(2, len(v.Argv))], " "), Parameters: map[string]any{"command": v.Command, "argv": v.Argv}, Details: details}
}

var redisReads = strings.Fields(`
	AUTH HELLO PING ECHO SELECT QUIT READONLY READWRITE WAIT
	MULTI EXEC DISCARD WATCH UNWATCH
	SUBSCRIBE PSUBSCRIBE UNSUBSCRIBE PUNSUBSCRIBE SSUBSCRIBE SUNSUBSCRIBE
	PUBSUB|CHANNELS PUBSUB|NUMSUB PUBSUB|NUMPAT PUBSUB|SHARDCHANNELS PUBSUB|SHARDNUMSUB
	INFO DBSIZE TIME LASTSAVE ROLE MEMORY|USAGE CLUSTER|SLOTS CLUSTER|SHARDS CLUSTER|NODES CLUSTER|INFO
	SCRIPT|EXISTS FUNCTION|LIST EVAL_RO EVALSHA_RO FCALL_RO
	COMMAND COMMAND|COUNT COMMAND|DOCS COMMAND|INFO COMMAND|LIST COMMAND|GETKEYS COMMAND|GETKEYSANDFLAGS
	CLIENT|SETNAME CLIENT|SETINFO CLIENT|GETNAME CLIENT|ID CLIENT|INFO
	TYPE TTL PTTL EXPIRETIME PEXPIRETIME EXISTS KEYS SCAN RANDOMKEY DUMP TOUCH SORT_RO
	OBJECT|ENCODING OBJECT|FREQ OBJECT|IDLETIME OBJECT|REFCOUNT
	GET MGET GETRANGE SUBSTR STRLEN GETBIT BITCOUNT BITPOS BITFIELD_RO LCS PFCOUNT
	HGET HMGET HGETALL HKEYS HVALS HLEN HEXISTS HSCAN HSTRLEN HRANDFIELD HTTL HPTTL HEXPIRETIME HPEXPIRETIME
	LRANGE LLEN LINDEX LPOS
	SMEMBERS SISMEMBER SMISMEMBER SCARD SSCAN SRANDMEMBER SINTER SINTERCARD SUNION SDIFF
	ZRANGE ZRANGEBYSCORE ZREVRANGE ZREVRANGEBYSCORE ZSCORE ZMSCORE ZCARD ZCOUNT ZRANK ZREVRANK ZSCAN
	ZRANGEBYLEX ZREVRANGEBYLEX ZLEXCOUNT ZRANDMEMBER ZUNION ZINTER ZINTERCARD ZDIFF
	XRANGE XREVRANGE XREAD XLEN XPENDING XINFO|CONSUMERS XINFO|GROUPS XINFO|STREAM
	GEOPOS GEODIST GEOSEARCH GEOHASH GEORADIUS_RO GEORADIUSBYMEMBER_RO
	JSON.GET JSON.MGET JSON.TYPE JSON.STRLEN JSON.ARRLEN JSON.ARRINDEX JSON.OBJKEYS JSON.OBJLEN JSON.RESP
	FT.SEARCH FT.AGGREGATE FT.PROFILE FT.INFO FT._LIST FT.EXPLAIN FT.EXPLAINCLI FT.SPELLCHECK FT.SYNDUMP FT.TAGVALS FT.DICTDUMP FT.SUGGET FT.SUGLEN
	TS.GET TS.MGET TS.RANGE TS.REVRANGE TS.MRANGE TS.MREVRANGE TS.INFO TS.QUERYINDEX
	BF.EXISTS BF.MEXISTS BF.INFO BF.CARD CF.EXISTS CF.MEXISTS CF.COUNT CF.INFO CMS.QUERY CMS.INFO TOPK.QUERY TOPK.COUNT TOPK.LIST TOPK.INFO
	TDIGEST.INFO TDIGEST.MIN TDIGEST.MAX TDIGEST.QUANTILE TDIGEST.CDF TDIGEST.RANK TDIGEST.REVRANK TDIGEST.BYRANK TDIGEST.BYREVRANK TDIGEST.TRIMMED_MEAN
`)
