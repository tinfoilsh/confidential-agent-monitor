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

// Resource is an object a request acts on, such as a repository, named by its values joined by /, such as acme/api, or unnamed where the request does not say which.
type Resource struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	// The connection's owner marked it private, though resources of its kind can be public or recipients.
	Private bool `json:"private,omitempty"`
}

// A kind of resource that requests name, such as a repository. Each list of Names gives parameters whose values, joined by /, name one, such as owner then repo.
// A last parameter written with a trailing *, such as path*, takes a value that may hold /.
type ResourceKind struct {
	Names [][]string `json:"names"`
	// The kind whose resources hold this kind's, each named by the start of the names of those it holds.
	Parent string `json:"parent,omitempty"`
	// Resources of the kind are public unless the connection's private patterns match them.
	Public bool `json:"public,omitempty"`
	// Resources of the kind, such as users, receive what a request delivers, which reaches anyone unless the connection's private patterns match them.
	Recipient bool `json:"recipient,omitempty"`
	// Names that differ only in letter case name the same resource.
	IgnoreCase bool `json:"ignore_case,omitempty"`
}

// Split cuts a name into the kind's parts, the last taking the rest of the name where it is a path.
func (k ResourceKind) Split(name string) []string {
	if shape := k.Names[0]; strings.HasSuffix(shape[len(shape)-1], "*") {
		return strings.SplitN(name, "/", len(shape))
	}
	return strings.Split(name, "/")
}

// Matches reports whether a pattern covers a name part by part, where * matches any run of characters and nothing else is special.
func (k ResourceKind) Matches(pattern, name string) bool {
	if k.IgnoreCase {
		pattern, name = strings.ToLower(pattern), strings.ToLower(name)
	}
	patterns, names := k.Split(pattern), k.Split(name)
	if len(patterns) != len(names) || len(names) != len(k.Names[0]) || slices.Contains(names, "") {
		return false
	}
	for i, p := range patterns {
		if !wildcard(p, names[i]) {
			return false
		}
	}
	return true
}

func wildcard(pattern, name string) bool {
	literals := strings.Split(pattern, "*")
	if len(literals) == 1 {
		return pattern == name
	}
	rest, ok := strings.CutPrefix(name, literals[0])
	for _, literal := range literals[1 : len(literals)-1] {
		if ok {
			_, rest, ok = strings.Cut(rest, literal)
		}
	}
	return ok && strings.HasSuffix(rest, literals[len(literals)-1])
}

// Ancestors lists the resources that hold a named resource, nearest first, each named by the start of its name.
func Ancestors(kinds map[string]ResourceKind, r Resource) []Resource {
	var held []Resource
	parts := strings.Split(r.Name, "/")
	for kind := kinds[r.Kind].Parent; kind != "" && r.Name != ""; kind = kinds[kind].Parent {
		held = append(held, Resource{Kind: kind, Name: strings.Join(parts[:len(kinds[kind].Names[0])], "/")})
	}
	return held
}

// A list names a resource where the scope selects each of its parameters as a string or a list of strings.
func selects(scope map[string]Selector, list []string) bool {
	return !slices.ContainsFunc(list, func(name string) bool {
		s, ok := scope[strings.TrimSuffix(name, "*")]
		return !ok || !slices.Contains([]string{"", "string", "array"}, s.Type)
	})
}

// ActsOn lists, unnamed, a resource of each kind whose names an operation selecting scope can give.
func ActsOn(kinds map[string]ResourceKind, scope map[string]Selector) []Resource {
	var kinded []Resource
	for _, kind := range slices.Sorted(maps.Keys(kinds)) {
		if slices.ContainsFunc(kinds[kind].Names, func(list []string) bool { return selects(scope, list) }) {
			kinded = append(kinded, Resource{Kind: kind})
		}
	}
	return kinded
}

// NameResources names what a request acts on: for each list of a kind's names that the scope selects, a resource named by
// the list's values, with one for each element of a list and none for an absent or empty list parameter. A missing value,
// a / outside a path, or an empty, . or .. segment, which no real name holds, leaves it unnamed. A resource that holds
// another named one is left out, as the request acts on what it holds.
func NameResources(kinds map[string]ResourceKind, scope map[string]Selector, parameters map[string]any) []Resource {
	var named []Resource
	for _, kind := range slices.Sorted(maps.Keys(kinds)) {
		k := kinds[kind]
		for _, list := range k.Names {
			if !selects(scope, list) {
				continue
			}
			combinations := [][]string{nil}
			for _, name := range list {
				parameter, path := strings.CutSuffix(name, "*")
				values := []any{parameters[parameter]}
				if elements, ok := parameters[parameter].([]any); ok || parameters[parameter] == nil && scope[parameter].Type == "array" {
					values = elements
				}
				var next [][]string
				for _, c := range combinations {
					for _, v := range values {
						s, _ := v.(string)
						if segments := strings.Split(s, "/"); len(segments) > 1 && !path || slices.ContainsFunc(segments, func(segment string) bool { return segment == "" || segment == "." || segment == ".." }) {
							s = ""
						}
						next = append(next, append(slices.Clone(c), s))
					}
				}
				combinations = next
			}
			for _, values := range combinations {
				r := Resource{Kind: kind}
				if !slices.Contains(values, "") {
					r.Name = strings.Join(values, "/")
				}
				if k.IgnoreCase {
					r.Name = strings.ToLower(r.Name)
				}
				if !slices.Contains(named, r) {
					named = append(named, r)
				}
			}
		}
	}
	held := map[Resource]bool{}
	for _, r := range named {
		for _, a := range Ancestors(kinds, r) {
			held[a] = true
		}
	}
	return slices.DeleteFunc(named, func(r Resource) bool { return held[r] })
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
