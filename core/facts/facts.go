package facts

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

type Principal struct {
	Key        string                     `json:"key"`
	Name       string                     `json:"name"`
	Groups     []string                   `json:"groups,omitempty"`
	Attributes map[string]json.RawMessage `json:"attributes,omitempty"`
}

func (p Principal) Same(q Principal) bool { return p.Key == q.Key && p.Name == q.Name }

type Operation struct {
	ID      string   `json:"id"`
	Action  string   `json:"action"`
	Effects []string `json:"effects"`
}

const CustomAction = "request"

// Resource is an object a request acts on, such as a repository, named by its values joined by /, such as acme/api.
type Resource struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// A kind of resource that requests name, such as a repository. Each list of Names gives parameters whose values, joined by /, name one, such as owner then repo.
type ResourceKind struct {
	Names [][]string `json:"names"`
	// Resources of the kind are public unless the connection's private globs match them.
	Public bool `json:"public,omitempty"`
}

// NameResources names a resource of each kind for each of its lists whose parameters all hold nonempty strings.
func NameResources(kinds map[string]ResourceKind, parameters map[string]any) []Resource {
	var named []Resource
	for _, kind := range slices.Sorted(maps.Keys(kinds)) {
		for _, list := range kinds[kind].Names {
			values := make([]string, len(list))
			for i, name := range list {
				values[i], _ = parameters[name].(string)
			}
			r := Resource{Kind: kind, Name: strings.Join(values, "/")}
			if r.Name != "" && !slices.Contains(values, "") && !slices.Contains(named, r) {
				named = append(named, r)
			}
		}
	}
	return named
}

type Observation struct {
	Operation  *Operation     `json:"operation"`
	Parameters map[string]any `json:"parameters"`
	Scope      map[string]any `json:"scope"`
	Resources  []Resource     `json:"resources,omitempty"`
	Title      string         `json:"title"`
	Details    any            `json:"details"`
	// Parameters that are values within Details, by JSON pointer, so that an encoding holds each once.
	Shared map[string]string `json:"shared,omitempty"`
}

func JSON[T any](value any) (out T, err error) {
	raw, err := json.Marshal(value)
	if err == nil {
		err = DecodeNumbers(raw, &out)
	}
	return
}

func WithoutShared(parameters map[string]any, shared map[string]string) map[string]any {
	if len(shared) == 0 {
		return parameters
	}
	out := maps.Clone(parameters)
	for name := range shared {
		delete(out, name)
	}
	return out
}

func RestoreShared(parameters map[string]any, details any, shared map[string]string) (map[string]any, error) {
	if parameters == nil && len(shared) != 0 {
		parameters = map[string]any{}
	}
	for name, at := range shared {
		read, err := CompilePointer(at)
		if err != nil {
			return nil, err
		}
		value, found := read(details)
		if _, taken := parameters[name]; taken || !found {
			return nil, fmt.Errorf("shared parameter %s is not in the details", name)
		}
		parameters[name] = value
	}
	return parameters, nil
}

func DecodeNumbers(raw []byte, dst any) error {
	return jsonv2.Unmarshal(raw, dst, jsonv2.RejectUnknownMembers(true), json.MergeWithLegacySemantics(true), jsonv2.WithUnmarshalers(jsonv2.UnmarshalFromFunc(func(dec *jsontext.Decoder, value *any) error {
		if dec.PeekKind() != '0' {
			return errors.ErrUnsupported
		}
		raw, err := dec.ReadValue()
		if err == nil {
			*value = json.Number(raw)
		}
		return err
	})))
}
