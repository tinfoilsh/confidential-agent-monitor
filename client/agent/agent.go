// Package agent calls the API a Perimeter serves each identity at agent.perimeter: what it can reach, its view of
// the policy, and the changes it proposes for the owner to review.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
)

// Host names the agent API inside the Perimeter's tunnel.
const Host = "agent.perimeter"

// Caller makes one request to the agent API as this identity and returns the body of a successful answer.
type Caller interface {
	Call(ctx context.Context, method, path string, body []byte) ([]byte, error)
}

type API struct{ Caller }

// Listing is what this identity can reach, and the CA that signs the Perimeter's certificates for those hosts.
type Listing struct {
	Connections []Connection `json:"connections"`
	CA          string       `json:"ca"`
}

type Connection struct {
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	State string `json:"state"`
	Host  string `json:"host"`
	// Hosts are the patterns of upstream hosts an HTTP connection serves.
	Hosts []string `json:"hosts"`
	// Placeholders stand for credentials, by the variable a tool reads each from. Only HTTP connections have them.
	Placeholders map[string]string `json:"placeholders"`
	Slots        []Slot            `json:"slots"`
	// Raw is the connection as the Perimeter sent it.
	Raw json.RawMessage `json:"-"`
}

// Slot is where the Perimeter puts a credential in requests to an origin.
type Slot struct {
	Origin string `json:"origin"`
	Path   string `json:"path"`
	Value  string `json:"value"`
	Basic  string `json:"basic"`
}

const StateReady = "ready"

func (c *Connection) UnmarshalJSON(data []byte) error {
	type plain Connection
	if err := json.Unmarshal(data, (*plain)(c)); err != nil {
		return err
	}
	c.Raw = bytes.Clone(data)
	return nil
}

func (a API) Connections(ctx context.Context) (listing Listing, err error) {
	data, err := a.Call(ctx, http.MethodGet, "/connections", nil)
	if err != nil {
		return listing, err
	}
	var shape struct {
		Connections json.RawMessage `json:"connections"`
	}
	if json.Unmarshal(data, &listing) != nil || json.Unmarshal(data, &shape) != nil || !bytes.HasPrefix(shape.Connections, []byte("[")) || listing.CA == "" {
		return Listing{}, errors.New("invalid connection list from the Perimeter")
	}
	return listing, nil
}

// Catalog is the connection types an owner can set up.
type Catalog struct {
	Presets map[string]Preset `json:"presets"`
	// Raw is the catalog as the Perimeter sent it.
	Raw json.RawMessage `json:"-"`
}

type Preset struct {
	Title string `json:"title"`
	Group string `json:"group"`
}

func (a API) Catalog(ctx context.Context) (catalog Catalog, err error) {
	data, err := a.Call(ctx, http.MethodGet, "/catalog", nil)
	if err != nil {
		return catalog, err
	}
	var shape struct {
		CatalogID  *string                    `json:"catalog_id"`
		Presets    map[string]json.RawMessage `json:"presets"`
		Vocabulary map[string]json.RawMessage `json:"vocabulary"`
	}
	invalid := errors.New("invalid preset catalog from the Perimeter")
	if json.Unmarshal(data, &shape) != nil || shape.CatalogID == nil || shape.Presets == nil || shape.Vocabulary == nil {
		return catalog, invalid
	}
	catalog.Presets = map[string]Preset{}
	for name, raw := range shape.Presets {
		var entry struct {
			Title *string `json:"title"`
			Group string  `json:"group"`
		}
		if json.Unmarshal(raw, &entry) != nil || entry.Title == nil {
			return Catalog{}, invalid
		}
		catalog.Presets[name] = Preset{*entry.Title, entry.Group}
	}
	catalog.Raw = data
	return catalog, nil
}

// Policy is this identity's access as TOML. The whole answer is in Raw.
type Policy struct {
	Source string          `json:"source"`
	Raw    json.RawMessage `json:"-"`
}

// Policy shows this identity's own access, or with global the global group and every connection.
func (a API) Policy(ctx context.Context, global bool) (policy Policy, err error) {
	path := "/policy"
	if global {
		path = "/admin/policy/global"
	}
	if policy.Raw, err = a.Call(ctx, http.MethodGet, path, nil); err == nil {
		err = json.Unmarshal(policy.Raw, &policy)
	}
	return policy, err
}

// Explanation says why this identity gets each effect's mode on a connection, and with an action what a request for
// it would be answered.
type Explanation struct {
	Resolved struct {
		Level   string             `json:"level"`
		Effects map[string]Setting `json:"effects"`
		Actions map[string]Setting `json:"actions"`
	} `json:"resolved"`
	Modes    map[string]Setting `json:"modes"`
	Decision struct {
		Outcome string   `json:"outcome"`
		Reasons []string `json:"reasons"`
		Gaps    []struct {
			ID      string `json:"id"`
			Message string `json:"message"`
		} `json:"gaps"`
	} `json:"decision"`
	Raw json.RawMessage `json:"-"`
}

// Setting is a mode and the part of the policy that sets it.
type Setting struct {
	Mode string `json:"mode"`
	From string `json:"from"`
}

func (a API) Explain(ctx context.Context, connection, action string) (explanation Explanation, err error) {
	query := url.Values{"connection": {connection}}
	if action != "" {
		query.Set("action", action)
	}
	if explanation.Raw, err = a.Call(ctx, http.MethodGet, "/explain?"+query.Encode(), nil); err == nil {
		err = json.Unmarshal(explanation.Raw, &explanation)
	}
	return explanation, err
}

// Propose submits changes for the owner to review and returns the Perimeter's receipt.
func (a API) Propose(ctx context.Context, proposal json.RawMessage) (json.RawMessage, error) {
	return a.Call(ctx, http.MethodPost, "/policy/proposals", proposal)
}

var (
	proposalID     = regexp.MustCompile(`^[A-Z2-7]{26,}$`)
	proposalStates = []string{"pending", "allowed", "denied", "outdated"}
)

// Proposal reports where a proposal this identity submitted stands.
func (a API) Proposal(ctx context.Context, id string) (json.RawMessage, error) {
	if !proposalID.MatchString(id) {
		return nil, errors.New("proposal ID must be at least 26 base32 characters")
	}
	data, err := a.Call(ctx, http.MethodGet, "/policy/proposals/"+id, nil)
	if err != nil {
		return nil, err
	}
	var status struct {
		ID    string `json:"id"`
		State string `json:"state"`
	}
	if json.Unmarshal(data, &status) != nil || status.ID != id || !slices.Contains(proposalStates, status.State) {
		return nil, errors.New("invalid proposal status from the Perimeter")
	}
	return data, nil
}
