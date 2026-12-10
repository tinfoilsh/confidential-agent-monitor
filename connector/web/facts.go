package web

import (
	"net/http"
	"net/url"

	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
)

type HTTPFacts struct {
	WebSocket  bool           `json:"websocket,omitempty"`
	Method     string         `json:"method"`
	Origin     string         `json:"origin"`
	Host       string         `json:"host"`
	Path       string         `json:"path"`
	Query      url.Values     `json:"query"`
	Headers    http.Header    `json:"headers"`
	Secrets    []string       `json:"secrets"`
	BodyKind   string         `json:"body_kind"`
	Body       any            `json:"body,omitempty"`
	BodyDigest string         `json:"body_digest,omitempty"`
	Form       url.Values     `json:"form,omitempty"`
	HeaderJSON map[string]any `json:"header_json,omitempty"`
}

type GraphQLFacts struct {
	Kind   string              `json:"kind"`
	Fields []GraphQLFieldFacts `json:"fields"`
}

type GraphQLFieldFacts struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

type Details struct {
	HTTP    *HTTPFacts    `json:"http,omitempty"`
	GraphQL *GraphQLFacts `json:"graphql,omitempty"`
}

// WebSocket reads decoded details, as an event carries them.
func WebSocket(o facts.Observation) (websocket bool, method string) {
	details, _ := o.Details.(map[string]any)
	layer, _ := details["http"].(map[string]any)
	websocket, _ = layer["websocket"].(bool)
	method, _ = layer["method"].(string)
	return websocket, method
}
