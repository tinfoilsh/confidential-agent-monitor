package web_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/coder/websocket"
	"github.com/tinfoilsh/confidential-agent-monitor/connector/web"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector/connectortest"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"github.com/tinfoilsh/confidential-agent-monitor/core/transport/netx"
)

const (
	get = iota
	post
	stream
	refused
	message
	refusedMessage
	kinds
)

const (
	host       = "upstream.test"
	marker     = "data:"
	echo       = `{"echo":1}`
	chunks     = 3
	bodyLimit  = 1 << 20
	sendBody   = `{"m":1}`
	refuseBody = `{"refused":true}`
)

type noSlots struct{}

func (noSlots) Claim(connector.Target) int { return -1 }
func (noSlots) Covers(string, string) bool { return false }
func (noSlots) Bind(*http.Request, string, func(string) string) ([]string, []string, func(*http.Request, func(context.Context, string) (string, error)) (*http.Request, error), error) {
	return nil, nil, nil, nil
}
func (noSlots) Answer(*http.Request, string, url.Values, func(string) string) http.HandlerFunc {
	return nil
}
func (noSlots) Place(r *http.Request, _ string, _ func(string) string, _ func(context.Context, string) (string, error)) (*http.Request, error) {
	return r, nil
}

func layer(o facts.Observation) map[string]any {
	details, _ := o.Details.(map[string]any)
	http, _ := details["http"].(map[string]any)
	return http
}

// FuzzExchanges runs HTTP requests and WebSocket messages through the connector: an approval describing each must be held when the upstream receives it and when its answer reaches the agent.
func FuzzExchanges(f *testing.F) {
	f.Add([]byte{get, stream, post, message, message})
	f.Add([]byte{refused, message, refusedMessage, message})
	f.Fuzz(func(t *testing.T, trace []byte) {
		gate := &connectortest.Gate{Refuse: func(o facts.Observation) bool {
			body, _ := layer(o)["body"].(map[string]any)
			return layer(o)["path"] == "/refused" || body["refused"] != nil
		}}
		approved := func(held bool, match func(facts.Observation) bool) bool {
			return slices.ContainsFunc(gate.Approvals(), func(a connectortest.Approval) bool { return (a.Held || !held) && match(a.Observation) })
		}
		var handlers sync.WaitGroup
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlers.Add(1)
			defer handlers.Done()
			if !approved(true, func(o facts.Observation) bool {
				return layer(o)["method"] == r.Method && layer(o)["path"] == r.URL.Path
			}) {
				gate.Fail(fmt.Errorf("the upstream received %s %s with no approval held", r.Method, r.URL.Path))
			}
			if r.URL.Path != "/ws" {
				for range chunks {
					if !approved(true, func(o facts.Observation) bool { return layer(o)["path"] == r.URL.Path }) {
						gate.Fail(fmt.Errorf("the upstream answered %s with no approval held", r.URL.Path))
					}
					io.WriteString(w, marker+r.URL.Path+"\n")
					w.(http.Flusher).Flush()
				}
				return
			}
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			for {
				_, body, err := conn.Read(context.Background())
				if err != nil {
					return
				}
				// A sent message's operation ends once the connector has written it, which can be before it is read here.
				if !approved(false, func(o facts.Observation) bool {
					sent, _ := json.Marshal(layer(o)["body"])
					return layer(o)["websocket"] == true && string(sent) == string(body)
				}) {
					gate.Fail(fmt.Errorf("the upstream received WebSocket message %s that was never approved", body))
				}
				if conn.Write(context.Background(), websocket.MessageText, []byte(echo)) != nil {
					return
				}
			}
		})
		serving, stop := context.WithCancel(t.Context())
		defer func() { stop(); handlers.Wait(); gate.Report(t) }()
		setup, err := web.New(nil, nil, []string{host}, noSlots{})
		if err != nil {
			t.Fatal(err)
		}
		// Pipes rather than loopback TCP, whose TIME_WAIT sockets pile up until connecting stalls the fuzzer.
		handler := web.Handler{Setup: setup, MaxBody: bodyLimit, ParseLimit: bodyLimit, Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			conn, server := net.Pipe()
			go netx.ServeConn(serving, server, &http.Server{Handler: upstream})
			return conn, nil
		}}}
		toAgent := func(p []byte) error {
			switch _, rest, found := bytes.Cut(p, []byte(marker)); {
			case bytes.Contains(p, []byte(echo)) && !approved(true, func(o facts.Observation) bool { return o.Operation != nil && o.Operation.ID == "websocket.receive" }):
				return errors.New("a WebSocket message reached the agent with no approval held")
			case found:
				path, _, _ := bytes.Cut(rest, []byte("\n"))
				if !approved(true, func(o facts.Observation) bool {
					return layer(o)["path"] == string(path) && layer(o)["websocket"] != true
				}) {
					return fmt.Errorf("the answer to %s reached the agent with no approval held", path)
				}
			}
			return nil
		}
		agent := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			conn, server := net.Pipe()
			go handler.Serve(t.Context(), gate.Watch(server, toAgent), "", connector.Target{Host: host, Port: 80}, gate.Gate)
			return conn, nil
		}}}
		defer agent.CloseIdleConnections()
		var socket *websocket.Conn
		defer func() {
			if socket != nil {
				socket.CloseNow()
			}
		}()
		for _, b := range trace {
			var response *http.Response
			switch int(b) % kinds {
			case get:
				response, err = agent.Get("http://" + host + "/a")
			case post:
				response, err = agent.Post("http://"+host+"/b", "application/json", strings.NewReader(sendBody))
			case stream:
				response, err = agent.Get("http://" + host + "/stream")
			case refused:
				response, err = agent.Get("http://" + host + "/refused")
			case message, refusedMessage:
				if socket == nil {
					if socket, _, err = websocket.Dial(t.Context(), "http://"+host+"/ws", &websocket.DialOptions{HTTPClient: agent}); err != nil {
						t.Fatal(err)
					}
				}
				body := sendBody
				if int(b)%kinds == refusedMessage {
					body = refuseBody
				}
				if socket.Write(t.Context(), websocket.MessageText, []byte(body)) == nil {
					if _, _, err := socket.Read(t.Context()); err == nil {
						continue
					}
				}
				socket.CloseNow()
				socket = nil
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, response.Body)
			response.Body.Close()
		}
	})
}
