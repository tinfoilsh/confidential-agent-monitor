package ssh

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

const (
	GitUploadPack  = "git-upload-pack"
	gitReceivePack = "git-receive-pack"
	gitProtocolEnv = "GIT_PROTOCOL"
	gitVersion2    = "version=2"
	gitPushOptions = "push-options"
	gitService     = "# service="
	pktLengthSize  = 4
)

var errGitVersion = errors.New("fetching over SSH needs Git protocol version 2, the default since Git 2.26")

// ServeGit answers Git over SSH for host by sending the smart HTTP requests of each command to h.
func ServeGit(ctx context.Context, conn net.Conn, hostKey ssh.Signer, host string, h http.Handler) {
	s := newStream(ctx, conn, nil)
	serveSessions(s, hostKey, func(*sync.WaitGroup) func(ssh.NewChannel) {
		return func(nc ssh.NewChannel) { gitSession(nc, gitRemote{ctx: s.ctx, handler: h, host: host}) }
	})
}

func gitSession(nc ssh.NewChannel, g gitRemote) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	for r := range reqs {
		e := eventForSSH(r)
		switch {
		case e.SSH.Env != nil && e.SSH.Env.Name == gitProtocolEnv:
			g.protocol = e.SSH.Env.Value
			r.Reply(true, nil)
		case r.Type == requestExec && e.Command != nil:
			r.Reply(true, nil)
			go ssh.DiscardRequests(reqs)
			status := 0
			if err := g.serve(ch, e.Command.Argv); err != nil {
				fmt.Fprintln(ch.Stderr(), err)
				status = exitRefused
			}
			ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(status)}))
			return
		default:
			r.Reply(false, nil)
		}
	}
}

type gitRemote struct {
	ctx                     context.Context
	handler                 http.Handler
	host, protocol, service string
	repository              string
}

func (g gitRemote) serve(ch ssh.Channel, argv []string) error {
	if len(argv) != 2 || argv[0] != GitUploadPack && argv[0] != gitReceivePack {
		return fmt.Errorf("only %s and %s are served", GitUploadPack, gitReceivePack)
	}
	g.service, g.repository = argv[0], "/"+strings.TrimPrefix(argv[1], "/")
	if g.service == GitUploadPack && !slices.Contains(strings.Split(g.protocol, ":"), gitVersion2) {
		return errGitVersion
	}
	var advertisement bytes.Buffer
	if err := g.send(http.MethodGet, "/info/refs", "service="+g.service, http.NoBody, &advertisement); err != nil {
		return err
	}
	refs := advertisement.Bytes()
	// Smart HTTP opens with a service line that Git over SSH does not send.
	if raw, lines, err := readSection(bytes.NewReader(refs)); err == nil && len(lines) == 1 && strings.HasPrefix(lines[0], gitService) {
		refs = refs[len(raw):]
	}
	if _, err := ch.Write(refs); err != nil {
		return err
	}
	for {
		request, lines, err := readSection(ch)
		if err != nil || len(lines) == 0 {
			return nil
		}
		if g.service == gitReceivePack {
			body, err := pushRequest(ch, request, lines)
			if err != nil {
				return err
			}
			return g.send(http.MethodPost, "/"+g.service, "", body, ch)
		}
		if err := g.send(http.MethodPost, "/"+g.service, "", bytes.NewReader(request), ch); err != nil {
			return err
		}
	}
}

func pushRequest(r io.Reader, commands []byte, lines []string) (io.Reader, error) {
	options, pack := false, false
	for _, line := range lines {
		command, capabilities, _ := strings.Cut(line, "\x00")
		options = options || slices.Contains(strings.Fields(capabilities), gitPushOptions)
		f := strings.Fields(command)
		pack = pack || len(f) == 3 && strings.Trim(f[1], "0") != ""
	}
	if options {
		section, _, err := readSection(r)
		if err != nil {
			return nil, err
		}
		commands = append(commands, section...)
	}
	if !pack {
		return bytes.NewReader(commands), nil
	}
	// The client ends its input after the pack, which carries no length of its own.
	return io.MultiReader(bytes.NewReader(commands), r), nil
}

func (g gitRemote) send(method, path, query string, body io.Reader, out io.Writer) error {
	r, err := http.NewRequestWithContext(g.ctx, method, "https://"+g.host, body)
	if err != nil {
		return err
	}
	r.URL = &url.URL{Path: g.repository + path, RawQuery: query}
	r.TLS = &tls.ConnectionState{ServerName: g.host}
	if g.protocol != "" {
		r.Header.Set("Git-Protocol", g.protocol)
	}
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/x-"+g.service+"-request")
		r.Header.Set("Accept", "application/x-"+g.service+"-result")
		if r.ContentLength == 0 {
			r.ContentLength = -1
		}
	}
	w := &gitResponse{header: http.Header{}, out: out}
	g.handler.ServeHTTP(w, r)
	if w.status != http.StatusOK {
		return fmt.Errorf("%s %s: %s", method, r.URL.Path, cmp.Or(strings.TrimSpace(w.refused.String()), http.StatusText(w.status)))
	}
	return nil
}

type gitResponse struct {
	header  http.Header
	status  int
	out     io.Writer
	refused bytes.Buffer
}

func (w *gitResponse) Header() http.Header { return w.header }

func (w *gitResponse) WriteHeader(status int) {
	if w.status == 0 && status >= http.StatusOK {
		w.status = status
	}
}

func (w *gitResponse) Write(b []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	if w.status != http.StatusOK {
		return w.refused.Write(b)
	}
	return w.out.Write(b)
}

func readSection(r io.Reader) (raw []byte, lines []string, err error) {
	for {
		length := make([]byte, pktLengthSize)
		if _, err := io.ReadFull(r, length); err != nil {
			return nil, nil, err
		}
		n, err := strconv.ParseUint(string(length), 16, 16)
		if err != nil {
			return nil, nil, err
		}
		raw = append(raw, length...)
		if n == 0 {
			return raw, lines, nil
		}
		// A delim-pkt or response-end-pkt has no payload.
		if n <= pktLengthSize {
			continue
		}
		payload := make([]byte, n-pktLengthSize)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, nil, err
		}
		raw, lines = append(raw, payload...), append(lines, string(payload))
	}
}
