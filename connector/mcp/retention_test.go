package mcp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tinfoilsh/confidential-agent-monitor/connector/mcp"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector/connectortest"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
)

const (
	call = iota
	callTwice
	callRefused
	kinds
)

var result = regexp.MustCompile(`result-(\d+)`)

// FuzzToolCalls calls tools through the connector: each call must reach the MCP server, and its result the agent, while the approval for it is held.
func FuzzToolCalls(f *testing.F) {
	f.Add([]byte{call})
	f.Add([]byte{callTwice, callRefused})
	f.Fuzz(func(t *testing.T, trace []byte) {
		gate := &connectortest.Gate{Refuse: func(o facts.Observation) bool { return o.Title == "Use refused" }}
		holds := func(n string) bool {
			return gate.Holds(func(a connectortest.Approval) bool {
				arguments, _ := a.Parameters["arguments"].(map[string]any)
				return a.Operation.Action == "use.echo" && fmt.Sprint(arguments["n"]) == n
			})
		}
		upstream := sdk.NewServer(&sdk.Implementation{Name: "upstream", Version: "test"}, nil)
		schema := map[string]any{"type": "object"}
		upstream.AddTool(&sdk.Tool{Name: "echo", InputSchema: schema}, func(_ context.Context, req *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
			var arguments struct{ N json.Number }
			json.Unmarshal(req.Params.Arguments, &arguments)
			if !holds(arguments.N.String()) {
				gate.Fail(fmt.Errorf("call %s reached the MCP server with no approval held for it", arguments.N))
			}
			return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: "result-" + arguments.N.String()}}}, nil
		})
		upstream.AddTool(&sdk.Tool{Name: "refused", InputSchema: schema}, func(context.Context, *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
			gate.Fail(fmt.Errorf("a refused call reached the MCP server"))
			return &sdk.CallToolResult{}, nil
		})
		server := httptest.NewServer(sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return upstream }, nil))
		defer server.Close()
		session, err := mcp.Open(t.Context(), &mcp.Setup{URL: server.URL}, mcp.Client{
			HTTP:    server.Client(),
			Expose:  func(s *mcp.Snapshot) ([]*sdk.Tool, string) { return s.Tools, "" },
			Timeout: 10 * time.Second,
			Name:    "monitor", Version: "test",
		})
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		toAgent := func(p []byte) error {
			for _, m := range result.FindAllSubmatch(p, -1) {
				if !holds(string(m[1])) {
					return fmt.Errorf("the result of call %s reached the agent with no approval held for it", m[1])
				}
			}
			return nil
		}
		var served sync.WaitGroup
		ctx, cancel := context.WithCancel(t.Context())
		defer func() {
			cancel()
			served.Wait()
			gate.Report(t)
		}()
		agent := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			client, conn := net.Pipe()
			served.Go(func() {
				defer conn.Close()
				session.Serve(ctx, gate.Watch(conn, toAgent), "", connector.Target{Host: "mcp.test", Port: 80}, gate.Gate)
			})
			return client, nil
		}}}
		defer agent.CloseIdleConnections()
		client, err := sdk.NewClient(&sdk.Implementation{Name: "agent", Version: "test"}, nil).
			Connect(t.Context(), &sdk.StreamableClientTransport{Endpoint: "http://mcp.test/", HTTPClient: agent, DisableStandaloneSSE: true}, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		var n atomic.Int32
		echo := func() {
			if _, err := client.CallTool(t.Context(), &sdk.CallToolParams{Name: "echo", Arguments: map[string]any{"n": n.Add(1)}}); err != nil {
				t.Error(err)
			}
		}
		for _, b := range trace {
			switch int(b) % kinds {
			case call:
				echo()
			case callTwice:
				var both sync.WaitGroup
				both.Go(echo)
				echo()
				both.Wait()
			case callRefused:
				if r, err := client.CallTool(t.Context(), &sdk.CallToolParams{Name: "refused"}); err != nil || !r.IsError {
					t.Errorf("a refused call answered %v, %v", r, err)
				}
			}
		}
	})
}
