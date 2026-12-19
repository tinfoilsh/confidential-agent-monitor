package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/client/agent"
)

const (
	// maxMCPReply limits a reply to the probe, and maxMCPLine a line of a reply that comes as a stream of events.
	maxMCPReply = 16 << 20
	maxMCPLine  = 1 << 20
	// maxMCPPages is how many pages of tools the probe reads before it gives a server up.
	maxMCPPages = 1000

	jsonRPCVersion = "2.0"
	// mcpVersion is the protocol version that the probe offers a server.
	mcpVersion       = "2025-11-25"
	mcpClientName    = "perimeter-client"
	mcpClientVersion = "1"
	mcpInitialize    = "initialize"
	mcpInitialized   = "notifications/initialized"
	mcpListTools     = "tools/list"
	mcpServerType    = "http"

	headerAccept     = "Accept"
	headerMCPSession = "Mcp-Session-Id"
	headerMCPVersion = "MCP-Protocol-Version"
	typeEventStream  = "text/event-stream"
	// eventData begins a line of an event that carries its data.
	eventData = "data:"
)

var (
	// mcpKinds are the kinds of connection that serve MCP.
	mcpKinds = []string{"mcp", "tinfoil-mcp"}
	// mcpVersions are the protocol versions that the probe speaks.
	mcpVersions = []string{"2024-11-05", "2025-03-26", "2025-06-18", mcpVersion}
)

// MCPServer is where an MCP client reaches a connection, as the configuration of such clients writes it.
type MCPServer struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// LoopbackAddress reads the address that MCP connections are served on: a loopback IP and a port.
func LoopbackAddress(value string) (host string, port int, err error) {
	address, err := netip.ParseAddrPort(value)
	if err != nil || !address.Addr().IsLoopback() {
		return "", 0, errors.New("--listen must be a loopback IP and port, for example 127.0.0.1:8400 or [::1]:8400")
	}
	return address.Addr().String(), int(address.Port()), nil
}

// ServeMCP listens on host for each ready MCP connection and counts the tools that each one shows. The connections
// take consecutive ports from port on, or free ports when it is 0. A line for each connection goes to log.
func (s *Session) ServeMCP(ctx context.Context, host string, port int, log io.Writer) (servers map[string]MCPServer, tools int, err error) {
	listing, err := s.api.Connections(ctx)
	if err != nil {
		return nil, 0, err
	}
	connections := slices.DeleteFunc(listing.Connections, func(c agent.Connection) bool { return !slices.Contains(mcpKinds, c.Kind) })
	if len(connections) == 0 {
		return nil, 0, errors.New("no reachable MCP connections; an HTTP API connection alone does not provide MCP tools")
	}
	servers = map[string]MCPServer{}
	for _, connection := range connections {
		if connection.State != agent.StateReady {
			fmt.Fprintf(log, "perimeter: MCP connection %s is %s\n", connection.Name, connection.State)
			continue
		}
		at := anyPort
		if port != anyPort {
			at = port + len(servers)
		}
		if at > maxPort {
			return nil, 0, errors.New("not enough consecutive ports; use --listen with port 0")
		}
		if at, err = s.listen(host, at, true, s.forwardTo(connection.Name+perimeterSuffix)); err != nil {
			return nil, 0, err
		}
		count, err := mcpProbe(ctx, host, at, s.client.Timeout)
		if err != nil {
			return nil, 0, err
		}
		url := plainScheme + "://" + net.JoinHostPort(host, strconv.Itoa(at)) + "/"
		servers[connection.Name] = MCPServer{mcpServerType, url}
		tools += count
		fmt.Fprintf(log, "perimeter: MCP %s ready at %s (%d tools)\n", connection.Name, url, count)
	}
	if len(servers) == 0 {
		return nil, 0, errors.New("no MCP connections are ready")
	}
	return servers, tools, nil
}

// mcpClient speaks just enough of MCP over HTTP to count the tools of a server.
type mcpClient struct {
	http     *http.Client
	url      string
	headers  http.Header
	sequence int
}

// mcpProbe counts the tools of the MCP server at host:port as a client would see them.
func mcpProbe(ctx context.Context, host string, port int, timeout time.Duration) (int, error) {
	client := &mcpClient{
		// The server is one of this session's own listeners, so no proxy from the environment applies.
		http: &http.Client{
			Timeout:       timeout,
			Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		url:     plainScheme + "://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/",
		headers: http.Header{headerContentType: {typeJSON}, headerAccept: {typeJSON + ", " + typeEventStream}},
	}
	result, err := client.request(ctx, mcpInitialize, map[string]any{"protocolVersion": mcpVersion, "capabilities": struct{}{},
		"clientInfo": map[string]string{"name": mcpClientName, "version": mcpClientVersion}}, false)
	if err != nil {
		return 0, err
	}
	var initialized struct {
		Version string `json:"protocolVersion"`
	}
	if json.Unmarshal(result, &initialized) != nil || !slices.Contains(mcpVersions, initialized.Version) {
		return 0, fmt.Errorf("unsupported MCP protocol version: %s", initialized.Version)
	}
	client.headers.Set(headerMCPVersion, initialized.Version)
	if _, err := client.request(ctx, mcpInitialized, nil, true); err != nil {
		return 0, err
	}
	count, cursor, seen := 0, "", map[string]bool{}
	for {
		params := map[string]string{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		if result, err = client.request(ctx, mcpListTools, params, false); err != nil {
			return 0, err
		}
		var page struct {
			Tools  []json.RawMessage `json:"tools"`
			Cursor string            `json:"nextCursor"`
		}
		if json.Unmarshal(result, &page) != nil || page.Tools == nil {
			return 0, errors.New("MCP tools/list returned an invalid tool list")
		}
		count += len(page.Tools)
		if cursor = page.Cursor; cursor == "" {
			return count, nil
		}
		if seen[cursor] || len(seen) >= maxMCPPages {
			return 0, errors.New("MCP tools/list pagination did not finish")
		}
		seen[cursor] = true
	}
}

// request sends a JSON-RPC message and returns the result of its reply. A notification has none.
func (c *mcpClient) request(ctx context.Context, method string, params any, notification bool) (json.RawMessage, error) {
	c.sequence++
	message := struct {
		Version string `json:"jsonrpc"`
		Method  string `json:"method"`
		ID      int    `json:"id,omitempty"`
		Params  any    `json:"params,omitempty"`
	}{Version: jsonRPCVersion, Method: method, Params: params}
	if !notification {
		message.ID = c.sequence
	}
	body, err := json.Marshal(message)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header = c.headers.Clone()
	response, err := c.http.Do(request)
	if err != nil {
		return nil, ended(ctx, err)
	}
	defer response.Body.Close()
	if response.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("MCP %s failed: HTTP %d", method, response.StatusCode)
	}
	if notification {
		_, err := io.Copy(io.Discard, response.Body)
		return nil, ended(ctx, err)
	}
	if session := response.Header.Get(headerMCPSession); session != "" {
		c.headers.Set(headerMCPSession, session)
	}
	var reply map[string]json.RawMessage
	if strings.Contains(response.Header.Get(headerContentType), typeEventStream) {
		reply, err = c.event(response.Body, method)
	} else {
		var data []byte
		if data, err = io.ReadAll(io.LimitReader(response.Body, maxMCPReply)); err == nil && json.Unmarshal(data, &reply) != nil {
			reply = nil
		}
	}
	if err != nil {
		return nil, ended(ctx, err)
	}
	failure, failed := reply["error"]
	if result, found := reply["result"]; found && !failed && c.answers(reply) {
		return result, nil
	}
	detail := "invalid response"
	if failed {
		detail = string(failure)
	}
	return nil, fmt.Errorf("MCP %s failed: %s", method, detail)
}

// event reads a stream of server-sent events up to the one that replies to the last request, past what else the
// server sends. The reply is nil when the stream cannot be read as such events.
func (c *mcpClient) event(body io.Reader, method string) (map[string]json.RawMessage, error) {
	reader := bufio.NewReader(body)
	var data [][]byte
	size := 0
	for {
		line, err := readLine(reader, maxMCPLine)
		if len(line) == 0 {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, fmt.Errorf("MCP %s stream ended before its reply", method)
			} else if err == errLongLine {
				return nil, nil
			}
			return nil, err
		}
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			message := bytes.Join(data, []byte("\n"))
			data, size = nil, 0
			// An event without data is none, such as the one a server sends first to give the stream an id.
			if len(message) == 0 {
				continue
			}
			var reply map[string]json.RawMessage
			if json.Unmarshal(message, &reply) != nil || c.answers(reply) {
				return reply, nil
			}
		} else if value, found := bytes.CutPrefix(line, []byte(eventData)); found {
			data = append(data, bytes.TrimSpace(value))
			if size += len(value); size > maxMCPReply {
				return nil, nil
			}
		}
	}
}

// answers reports whether reply carries the ID of the last request.
func (c *mcpClient) answers(reply map[string]json.RawMessage) bool {
	var id float64
	return json.Unmarshal(reply["id"], &id) == nil && id == float64(c.sequence)
}
