package browser_test

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
	"github.com/tinfoilsh/confidential-agent-monitor/connector/browser"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector/connectortest"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"github.com/tinfoilsh/confidential-agent-monitor/core/transport/netx"
)

// Each page offers the functions the browser extension would.
const page = `<script>window.text = id => "text of " + location.pathname; window.snapshot = id => "snapshot of " + location.pathname</script>`

var requests = []string{"POST /navigate /a", "POST /navigate /b", "GET /text", "GET /snapshot", "POST /navigate /refused"}

// hooked checks each Write before it happens, and passes what it finds to failed once the Write succeeds.
type hooked struct {
	net.Conn
	check  func([]byte) error
	failed func(error)
}

func (h *hooked) Write(p []byte) (int, error) {
	problem := h.check(p)
	n, err := h.Conn.Write(p)
	if err == nil && problem != nil {
		h.failed(problem)
	}
	return n, err
}

// FuzzCommands sends a trace of commands through the connector to a real browser: each answer must reach the agent while the approval for its command is held.
func FuzzCommands(f *testing.F) {
	chromium, err := exec.LookPath("chromium")
	if err != nil {
		f.Skip("chromium is not installed")
	}
	pages := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(page)) }))
	defer pages.Close()
	f.Add([]byte{2})
	f.Add([]byte{1, 3, 4, 2})
	f.Fuzz(func(t *testing.T, trace []byte) {
		var mu sync.Mutex
		var problems []error
		failed := func(err error) {
			mu.Lock()
			defer mu.Unlock()
			problems = append(problems, err)
		}
		gate := &connectortest.Gate{Refuse: func(o facts.Observation) bool { return strings.HasSuffix(o.Title, "/refused") }}
		start := pages.URL + "/start"
		session, err := browser.Open(t.Context(), browser.Browser{
			Allocate: func(ctx context.Context, _ string) (context.Context, context.CancelFunc) {
				return chromedp.NewExecAllocator(ctx, append(chromedp.DefaultExecAllocatorOptions[:], chromedp.ExecPath(chromium))...)
			},
			StartURL:       start,
			Worker:         func(t *target.Info) bool { return t.URL == start },
			Proxy:          http.NotFoundHandler(),
			ServeListener:  netx.ServeListener,
			ServeHTTP:      netx.ServeConn,
			Form:           func(string, string) (string, string, []string, error) { return "", "", nil, nil },
			CommandTimeout: 10 * time.Second,
			CaptureTimeout: 10 * time.Second,
			MaxBody:        1 << 16,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		var command string
		toAgent := func(p []byte) error {
			if !bytes.HasPrefix(p, []byte("HTTP/1.1 200")) {
				return nil
			}
			if !slices.ContainsFunc(gate.Approvals(), func(a connectortest.Approval) bool { return a.Held && a.Operation.Action == command }) {
				return fmt.Errorf("the answer to %s reached the agent with no approval held for it", command)
			}
			return nil
		}
		ctx, cancel := context.WithCancel(t.Context())
		var served sync.WaitGroup
		defer func() {
			cancel()
			served.Wait()
			mu.Lock()
			defer mu.Unlock()
			for _, err := range problems {
				t.Error(err)
			}
		}()
		agent := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			client, conn := net.Pipe()
			served.Go(func() {
				defer conn.Close()
				session.Serve(ctx, &hooked{conn, toAgent, failed}, "", connector.Target{}, gate.Gate)
			})
			return client, nil
		}}}
		defer agent.CloseIdleConnections()
		for _, b := range trace {
			fields := strings.Fields(requests[int(b)%len(requests)])
			command = strings.TrimPrefix(fields[1], "/")
			var body string
			if len(fields) == 3 {
				body = `{"url": "` + pages.URL + fields[2] + `"}`
			}
			req, _ := http.NewRequestWithContext(t.Context(), fields[0], "http://browser"+fields[1], strings.NewReader(body))
			resp, err := agent.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
		}
	})
}
