package facts

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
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

type Action struct {
	Title   string   `json:"title"`
	Effects []string `json:"effects,omitempty"`
}

type Observation struct {
	Operation  *Operation     `json:"operation"`
	Parameters map[string]any `json:"parameters"`
	Scope      map[string]any `json:"scope"`
	Resources  Resources      `json:"resources,omitempty"`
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
