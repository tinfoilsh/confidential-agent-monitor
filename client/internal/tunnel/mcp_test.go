package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLoopbackAddress(t *testing.T) {
	tests := []struct {
		value string
		host  string
		port  int
	}{
		{"127.0.0.1:8400", "127.0.0.1", 8400}, {"[::1]:8400", "::1", 8400}, {"127.0.0.1:0", "127.0.0.1", 0}, {"127.5.6.7:1", "127.5.6.7", 1},
		{"[::ffff:127.0.0.1]:80", "::ffff:127.0.0.1", 80}, {"[0:0:0:0:0:0:0:1]:80", "::1", 80},
		{value: "127.0.0.1"}, {value: "localhost:80"}, {value: "10.0.0.1:80"}, {value: "::1:80"}, {value: "127.0.0.1:x"}, {value: "127.0.0.1:70000"},
		{value: "[::1]"}, {value: ""}, {value: "127.0.0.1:"}, {value: "0.0.0.0:80"}, {value: "[::1:80"}, {value: "127.0.0.1:80/path"}, {value: "u@127.0.0.1:80"},
	}
	for _, test := range tests {
		host, port, err := LoopbackAddress(test.value)
		if test.host == "" {
			if err == nil || err.Error() != "--listen must be a loopback IP and port, for example 127.0.0.1:8400 or [::1]:8400" {
				t.Errorf("LoopbackAddress(%q) = %q, %d, %v", test.value, host, port, err)
			}
		} else if err != nil || host != test.host || port != test.port {
			t.Errorf("LoopbackAddress(%q) = %q, %d, %v, want %q, %d", test.value, host, port, err, test.host, test.port)
		}
	}
}

// fakeMCP is an MCP server over HTTP that lists the tools of pages, a page for each request. It holds its clients to
// the session and the protocol version that it gave them.
type fakeMCP struct {
	version string
	pages   [][]string
	// stream answers with server-sent events, after events that are not the reply.
	stream bool
	// instead answers a request itself when it returns true.
	instead func(w http.ResponseWriter, method string, id int) bool

	lock     sync.Mutex
	requests []string
}

func (m *fakeMCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var message struct {
		Version string          `json:"jsonrpc"`
		Method  string          `json:"method"`
		ID      *int            `json:"id"`
		Params  *map[string]any `json:"params"`
	}
	body, _ := io.ReadAll(r.Body)
	m.lock.Lock()
	m.requests = append(m.requests, string(body))
	m.lock.Unlock()
	parsed := json.Unmarshal(body, &message) == nil
	initialize := message.Method == "initialize"
	session, version := r.Header.Get("Mcp-Session-Id"), r.Header.Get("Mcp-Protocol-Version")
	switch {
	case r.Method != "POST" || r.URL.Path != "/" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != "application/json, text/event-stream",
		!parsed || message.Version != "2.0",
		initialize && (session != "" || version != ""),
		!initialize && (session != "session-1" || version != m.version):
		http.Error(w, "not what an MCP client sends", http.StatusBadRequest)
		return
	}
	id := 0
	if message.ID != nil {
		id = *message.ID
	}
	if m.instead != nil && m.instead(w, message.Method, id) {
		return
	}
	var result any
	switch message.Method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "session-1")
		result = map[string]any{"protocolVersion": m.version, "capabilities": map[string]any{}, "serverInfo": map[string]string{"name": "fake"}}
	case "notifications/initialized":
		if message.ID != nil {
			http.Error(w, "a notification has no ID", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	case "tools/list":
		page := 0
		if message.Params == nil {
			http.Error(w, "no parameters", http.StatusBadRequest)
			return
		} else if cursor, paged := (*message.Params)["cursor"].(string); paged {
			page, _ = strconv.Atoi(strings.TrimPrefix(cursor, "page-"))
		}
		tools := []map[string]string{}
		for _, name := range m.pages[page] {
			tools = append(tools, map[string]string{"name": name})
		}
		list := map[string]any{"tools": tools}
		if page+1 < len(m.pages) {
			list["nextCursor"] = "page-" + strconv.Itoa(page+1)
		}
		result = list
	}
	reply, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
	if !m.stream {
		w.Header().Set("Content-Type", "application/json")
		w.Write(reply)
		return
	}
	// The reply follows a comment, a notification of the server's and an event without data, and spans two lines.
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	fmt.Fprintf(w, ": hello\r\n\r\nid: 1\r\ndata: \r\n\r\nevent: message\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\r\n\r\nid: 7\n\n")
	fmt.Fprintf(w, "event: message\ndata:%s\ndata:   %s  \n\n", reply[:1], reply[1:])
}

func (m *fakeMCP) asked() string {
	m.lock.Lock()
	defer m.lock.Unlock()
	return strings.Join(m.requests, "\n")
}

func (m *fakeMCP) serve(t *testing.T) (string, int) {
	t.Helper()
	server := httptest.NewServer(m)
	t.Cleanup(server.Close)
	address := server.Listener.Addr().(*net.TCPAddr)
	return address.IP.String(), address.Port
}

func TestMCPProbe(t *testing.T) {
	respond := func(status int, contentType, body string) func(http.ResponseWriter, string, int) bool {
		return func(w http.ResponseWriter, method string, id int) bool {
			w.Header().Set("Content-Type", contentType)
			w.WriteHeader(status)
			io.WriteString(w, strings.ReplaceAll(body, "ID", strconv.Itoa(id)))
			return true
		}
	}
	only := func(method string, instead func(http.ResponseWriter, string, int) bool) func(http.ResponseWriter, string, int) bool {
		return func(w http.ResponseWriter, asked string, id int) bool {
			return asked == method && instead(w, asked, id)
		}
	}
	tests := []struct {
		name    string
		server  *fakeMCP
		want    int
		wantErr string
	}{
		{name: "one page as JSON", server: &fakeMCP{version: "2025-06-18", pages: [][]string{{"read", "write"}}}, want: 2},
		{name: "no tools", server: &fakeMCP{version: "2024-11-05", pages: [][]string{{}}}, want: 0},
		{name: "pages as events", server: &fakeMCP{version: "2025-11-25", stream: true, pages: [][]string{{"a", "b"}, {"c"}, {}, {"d", "e", "f"}}}, want: 6},
		{name: "version that this client does not speak", server: &fakeMCP{version: "1999-01-01"}, wantErr: "unsupported MCP protocol version: 1999-01-01"},
		{name: "status of an error", server: &fakeMCP{instead: respond(500, "text/plain", "broken")}, wantErr: "MCP initialize failed: HTTP 500"},
		{name: "redirect", server: &fakeMCP{instead: respond(307, "text/plain", "")}, wantErr: "MCP initialize failed: HTTP 307"},
		{name: "error of the protocol", server: &fakeMCP{version: "2025-06-18", instead: only("tools/list",
			respond(200, "application/json", `{"jsonrpc": "2.0", "id": ID, "error": {"code": -32601, "message": "Method not found"}}`))},
			wantErr: `MCP tools/list failed: {"code": -32601, "message": "Method not found"}`},
		{name: "reply to another request", server: &fakeMCP{instead: respond(200, "application/json", `{"jsonrpc": "2.0", "id": 99, "result": {}}`)},
			wantErr: "MCP initialize failed: invalid response"},
		{name: "reply without a result", server: &fakeMCP{instead: respond(200, "application/json", `{"jsonrpc": "2.0", "id": ID}`)},
			wantErr: "MCP initialize failed: invalid response"},
		{name: "reply that is no object", server: &fakeMCP{instead: respond(200, "application/json", `[1, 2]`)}, wantErr: "MCP initialize failed: invalid response"},
		{name: "reply that is no JSON", server: &fakeMCP{instead: respond(200, "text/html", `<html>`)}, wantErr: "MCP initialize failed: invalid response"},
		{name: "events that end before the reply", server: &fakeMCP{instead: respond(200, "text/event-stream", "data: {\"jsonrpc\": \"2.0\", \"id\": 99, \"result\": {}}\n\ndata: {")},
			wantErr: "MCP initialize stream ended before its reply"},
		{name: "event that is no JSON", server: &fakeMCP{instead: respond(200, "text/event-stream", "data: nonsense\n\n")}, wantErr: "MCP initialize failed: invalid response"},
		{name: "tools that are no list", server: &fakeMCP{version: "2025-06-18", instead: only("tools/list",
			respond(200, "application/json", `{"jsonrpc": "2.0", "id": ID, "result": {"tools": {"a": 1}}}`))}, wantErr: "MCP tools/list returned an invalid tool list"},
		{name: "no tools at all", server: &fakeMCP{version: "2025-06-18", instead: only("tools/list",
			respond(200, "application/json", `{"jsonrpc": "2.0", "id": ID, "result": {}}`))}, wantErr: "MCP tools/list returned an invalid tool list"},
		{name: "pages without an end", server: &fakeMCP{version: "2025-06-18", instead: only("tools/list",
			respond(200, "application/json", `{"jsonrpc": "2.0", "id": ID, "result": {"tools": [{}], "nextCursor": "again"}}`))}, wantErr: "MCP tools/list pagination did not finish"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			host, port := test.server.serve(t)
			got, err := mcpProbe(context.Background(), host, port, 5*time.Second)
			if test.wantErr != "" {
				if err == nil || err.Error() != test.wantErr {
					t.Fatalf("mcpProbe = %d, %v, want error %q; the server was asked\n%s", got, err, test.wantErr, test.server.asked())
				}
			} else if err != nil || got != test.want {
				t.Fatalf("mcpProbe = %d, %v, want %d; the server was asked\n%s", got, err, test.want, test.server.asked())
			}
		})
	}
}

func TestMCPProbeRequests(t *testing.T) {
	server := fakeMCP{version: "2025-03-26", pages: [][]string{{"a"}, {"b"}}}
	host, port := server.serve(t)
	if got, err := mcpProbe(context.Background(), host, port, 5*time.Second); err != nil || got != 2 {
		t.Fatalf("mcpProbe = %d, %v", got, err)
	}
	want := `{"jsonrpc":"2.0","method":"initialize","id":1,"params":{"capabilities":{},"clientInfo":{"name":"perimeter-client","version":"1"},"protocolVersion":"2025-11-25"}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","method":"tools/list","id":3,"params":{}}
{"jsonrpc":"2.0","method":"tools/list","id":4,"params":{"cursor":"page-1"}}`
	if got := server.asked(); got != want {
		t.Errorf("the server was asked\n%s\nwant\n%s", got, want)
	}
}

func TestMCPProbeEnds(t *testing.T) {
	release := make(chan struct{})
	server := fakeMCP{instead: func(http.ResponseWriter, string, int) bool { <-release; return true }}
	host, port := server.serve(t)
	defer close(release)

	interrupted := errors.New("interrupted")
	ctx, cancel := context.WithCancelCause(context.Background())
	time.AfterFunc(100*time.Millisecond, func() { cancel(interrupted) })
	if _, err := mcpProbe(ctx, host, port, time.Minute); err != interrupted {
		t.Errorf("mcpProbe with an ended context = %v, want its cause", err)
	}
	if _, err := mcpProbe(context.Background(), host, port, 100*time.Millisecond); err == nil || !strings.Contains(err.Error(), "Client.Timeout") {
		t.Errorf("mcpProbe past its timeout = %v", err)
	}
}

// relayTo serves a connection of the fake SOCKS server with the server at address.
func relayTo(address string) func(net.Conn) {
	return func(conn net.Conn) {
		upstream, err := net.Dial("tcp", address)
		if err != nil {
			return
		}
		defer upstream.Close()
		go func() {
			io.Copy(upstream, conn)
			upstream.(*net.TCPConn).CloseWrite()
		}()
		io.Copy(conn, upstream)
	}
}

const (
	toolsConnection = `{"kind": "mcp", "name": "tools", "state": "ready", "host": "tools.perimeter", "hosts": null, "placeholders": null, "slots": null}`
	notesConnection = `{"kind": "tinfoil-mcp", "name": "notes", "state": "ready", "host": "notes.perimeter", "hosts": null, "placeholders": null, "slots": null}`
	laterConnection = `{"kind": "mcp", "name": "later", "state": "error", "host": "later.perimeter", "hosts": null, "placeholders": null, "slots": null}`
)

// mcpSession is a session whose Perimeter has the MCP connections tools, with two tools, and notes, with one.
func mcpSession(t *testing.T, connections ...string) *Session {
	t.Helper()
	tools, notes := &fakeMCP{version: "2025-06-18", pages: [][]string{{"read", "write"}}}, &fakeMCP{version: "2025-11-25", stream: true, pages: [][]string{{"note"}}}
	toolsHost, toolsPort := tools.serve(t)
	notesHost, notesPort := notes.serve(t)
	return testSession(t, listingOf(t, testCA(t), connections...), func(target string) func(net.Conn) {
		switch target {
		case "tools.perimeter:80":
			return relayTo(net.JoinHostPort(toolsHost, strconv.Itoa(toolsPort)))
		case "notes.perimeter:80":
			return relayTo(net.JoinHostPort(notesHost, strconv.Itoa(notesPort)))
		}
		return nil
	})
}

// freePorts finds count consecutive ports on host that nothing listens on.
func freePorts(t *testing.T, host string, count int) int {
	t.Helper()
search:
	for range 50 {
		first, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
		if err != nil {
			t.Skip(err)
		}
		port := first.Addr().(*net.TCPAddr).Port
		first.Close()
		for next := port; next < port+count; next++ {
			listener, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(next)))
			if err != nil {
				continue search
			}
			listener.Close()
		}
		return port
	}
	t.Skip("no consecutive free ports")
	return 0
}

func TestServeMCP(t *testing.T) {
	session := mcpSession(t, githubConnection, laterConnection, toolsConnection, notesConnection)
	var log bytes.Buffer
	servers, tools, err := session.ServeMCP(context.Background(), "127.0.0.1", 0, &log)
	if err != nil {
		t.Fatal(err)
	}
	if tools != 3 || len(servers) != 2 || servers["tools"].Type != "http" || servers["notes"].Type != "http" || servers["tools"].URL == servers["notes"].URL {
		t.Errorf("ServeMCP = %v with %d tools", servers, tools)
	}
	wantLog := "perimeter: MCP connection later is error\nperimeter: MCP tools ready at " + servers["tools"].URL + " (2 tools)\n" +
		"perimeter: MCP notes ready at " + servers["notes"].URL + " (1 tools)\n"
	if log.String() != wantLog {
		t.Errorf("log = %q, want %q", log.String(), wantLog)
	}
	// An MCP client reaches each connection at its URL for as long as the session lasts.
	for name, server := range servers {
		response, err := http.Post(server.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","method":"initialize","id":1}`))
		if err != nil || response.StatusCode != 400 {
			t.Fatalf("%s at %s answered %v, %v", name, server.URL, response, err)
		}
		response.Body.Close()
	}
	session.Close()
	if _, err := http.Post(servers["tools"].URL, "application/json", strings.NewReader("{}")); err == nil {
		t.Error("an MCP listener outlived its session")
	}
}

func TestServeMCPPorts(t *testing.T) {
	session := mcpSession(t, toolsConnection, laterConnection, notesConnection)
	port := freePorts(t, "127.0.0.1", 2)
	servers, _, err := session.ServeMCP(context.Background(), "127.0.0.1", port, io.Discard)
	want := map[string]MCPServer{"tools": {"http", fmt.Sprintf("http://127.0.0.1:%d/", port)}, "notes": {"http", fmt.Sprintf("http://127.0.0.1:%d/", port+1)}}
	if err != nil || len(servers) != 2 || servers["tools"] != want["tools"] || servers["notes"] != want["notes"] {
		t.Errorf("ServeMCP from port %d = %v, %v, want %v", port, servers, err, want)
	}

	// A port that somebody else listens on is not shared.
	session = mcpSession(t, toolsConnection)
	taken := listenLoopback(t)
	defer taken.Close()
	if _, _, err := session.ServeMCP(context.Background(), "127.0.0.1", taken.Addr().(*net.TCPAddr).Port, io.Discard); err == nil || !strings.Contains(err.Error(), "address already in use") {
		t.Errorf("ServeMCP on a port in use = %v", err)
	}

	if last, err := net.Listen("tcp", "127.0.0.1:65535"); err == nil {
		last.Close()
		session = mcpSession(t, toolsConnection, notesConnection)
		if _, _, err := session.ServeMCP(context.Background(), "127.0.0.1", 65535, io.Discard); err == nil || err.Error() != "not enough consecutive ports; use --listen with port 0" {
			t.Errorf("ServeMCP from the last port = %v", err)
		}
	}

	if listener, err := net.Listen("tcp", "[::1]:0"); err == nil {
		listener.Close()
		session = mcpSession(t, toolsConnection)
		servers, tools, err := session.ServeMCP(context.Background(), "::1", 0, io.Discard)
		if err != nil || tools != 2 || !strings.HasPrefix(servers["tools"].URL, "http://[::1]:") {
			t.Errorf("ServeMCP on ::1 = %v, %d, %v", servers, tools, err)
		}
	}
}

func TestServeMCPWithoutConnections(t *testing.T) {
	tests := []struct {
		name        string
		connections []string
		wantErr     string
	}{
		{"none", []string{githubConnection, postgresConnection}, "no reachable MCP connections; an HTTP API connection alone does not provide MCP tools"},
		{"none ready", []string{laterConnection}, "no MCP connections are ready"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			session := mcpSession(t, test.connections...)
			servers, tools, err := session.ServeMCP(context.Background(), "127.0.0.1", 0, io.Discard)
			if err == nil || err.Error() != test.wantErr || servers != nil || tools != 0 {
				t.Errorf("ServeMCP = %v, %d, %v, want error %q", servers, tools, err, test.wantErr)
			}
		})
	}

	// The Perimeter closes the connection to a server it refuses, which ends the request to it.
	session := mcpSession(t, `{"kind": "mcp", "name": "other", "state": "ready"}`)
	if servers, tools, err := session.ServeMCP(context.Background(), "127.0.0.1", 0, io.Discard); !errors.As(err, new(*url.Error)) || servers != nil || tools != 0 {
		t.Errorf("ServeMCP of a refused connection = %v, %d, %v", servers, tools, err)
	}
}
