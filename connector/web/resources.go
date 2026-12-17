package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// The most bytes of a resource list's answer read.
const maxResourceListBytes = 4 << 20

type Listed struct {
	Value string `json:"value"`
	Label string `json:"label,omitempty"`
}

// Control serves GET /resources/{kind}, which lists what the kind's resource list answers with the connection's credentials.
func (h Handler) Control() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /resources/{kind}", func(w http.ResponseWriter, r *http.Request) {
		listed, err := h.list(r.Context(), r.PathValue("kind"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(listed)
	})
	return mux
}

func (h Handler) list(ctx context.Context, kind string) ([]Listed, error) {
	l := h.resources[kind].List
	if l == nil {
		return nil, fmt.Errorf("this connection lists no %s resources", kind)
	}
	op := h.Preset.Operations[l.Operation]
	origin, base := op.Origin, ""
	if origin == "{origin}" {
		origin, base = h.origin, h.base
	}
	query := url.Values{}
	for key, value := range l.Query {
		query.Set(key, value)
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+base+op.Path+"?"+query.Encode(), nil)
	if err == nil {
		r, err = h.slots.Place(r, origin, h.Placeholder, h.Secret)
	}
	if err != nil {
		return nil, err
	}
	resp, err := h.Transport.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("listing resources failed: %s", resp.Status)
	}
	var answer any
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResourceListBytes)).Decode(&answer); err != nil {
		return nil, err
	}
	if l.Items != "" {
		fields, _ := answer.(map[string]any)
		answer = fields[l.Items]
	}
	items, _ := answer.([]any)
	listed := []Listed{}
	for _, item := range items {
		fields, _ := item.(map[string]any)
		value, _ := fields[l.Value].(string)
		label, _ := fields[l.Label].(string)
		if value != "" {
			listed = append(listed, Listed{value, label})
		}
	}
	return listed, nil
}
