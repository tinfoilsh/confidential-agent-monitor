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

type Action struct {
	Title   string   `json:"title"`
	Effects []string `json:"effects,omitempty"`
}

const (
	ReachPublic    = "public"
	ReachRecipient = "recipient"
)

// Resource is an object a request acts on, such as a repository, named by its values joined by /, such as acme/api, or unnamed where the request does not say which.
type Resource struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	// The reach of its kind, or else of the nearest kind holding it.
	Reach string `json:"reach,omitempty"`
	// One of the connection's private patterns matches the nearest of it and the resources holding it whose kind has a reach.
	Private bool `json:"private,omitempty"`
}

// Template names a resource by its parameters' values, such as {owner}/{repo}, where a last parameter written {path*} takes a value that may hold /.
type Template string

// Parameters lists the template's parameters and whether the last takes a value that may hold /, or none where it is no such template.
func (t Template) Parameters() (parameters []string, path bool) {
	parts, err := CompilePath(string(t), "/")
	if err != nil || len(parts) == 0 || slices.ContainsFunc(parts, func(p PathPart) bool { return p.Name == "" || p.Prefix+p.Suffix != "" }) {
		return nil, false
	}
	for _, p := range parts {
		parameters = append(parameters, p.Name)
	}
	return parameters, parts[len(parts)-1].Rest
}

// A kind of resource that requests name, such as a repository, by any of its Names, the first giving their shape.
type ResourceKind struct {
	Names []Template `json:"names"`
	// The kind with the longest name template that starts this kind's first, whose resources hold this kind's.
	Parent string `json:"-"`
	// Resources of a public kind are public, and those of a recipient kind, such as users, receive what a request delivers, which reaches anyone, unless the connection's private patterns match them.
	Reach string `json:"reach,omitempty"`
	// Names that differ only in letter case name the same resource.
	IgnoreCase bool `json:"ignore_case,omitempty"`
}

// Matches reports whether a pattern covers a named resource, where * matches within a part of its name and ** across parts.
func (k ResourceKind) Matches(pattern, name string) bool {
	if k.IgnoreCase {
		pattern, name = strings.ToLower(pattern), strings.ToLower(name)
	}
	return name != "" && Match(pattern, name, '/')
}

// Kinds are the kinds of resource a preset's requests act on, by name.
type Kinds map[string]ResourceKind

func (kinds *Kinds) UnmarshalJSON(raw []byte) error {
	var decoded map[string]ResourceKind
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return err
	}
	for kind, k := range decoded {
		valid := len(k.Names) != 0 && slices.Contains([]string{"", ReachPublic, ReachRecipient}, k.Reach)
		for _, t := range k.Names {
			shape, path := k.Names[0].Parameters()
			list, rest := t.Parameters()
			valid = valid && list != nil && len(list) == len(shape) && rest == path
		}
		if !valid {
			return fmt.Errorf("resource kind %s needs name templates of one shape and a reach of public or recipient if any", kind)
		}
	}
	for kind, k := range decoded {
		var parents []string
		longest := 0
		for _, other := range slices.Sorted(maps.Keys(decoded)) {
			for _, t := range decoded[other].Names {
				if !strings.HasPrefix(string(k.Names[0]), string(t)+"/") || len(t) < longest {
					continue
				}
				if len(t) > longest {
					longest, parents = len(t), nil
				}
				parents = append(parents, other)
			}
		}
		if parents = slices.Compact(parents); len(parents) > 1 || len(parents) == 1 && decoded[parents[0]].IgnoreCase != k.IgnoreCase {
			return fmt.Errorf("resource kind %s needs one kind whose name template starts its own, agreeing on ignore_case", kind)
		}
		if len(parents) == 1 {
			k.Parent = parents[0]
			decoded[kind] = k
		}
	}
	*kinds = decoded
	return nil
}

// Public reports whether resources of some kind are public.
func (kinds Kinds) Public() bool {
	return slices.ContainsFunc(slices.Collect(maps.Values(kinds)), func(k ResourceKind) bool { return k.Reach == ReachPublic })
}

// Ancestors lists the resources that hold a named resource, nearest first, each named by the start of its name.
func Ancestors(kinds map[string]ResourceKind, r Resource) []Resource {
	var held []Resource
	parts := strings.Split(r.Name, "/")
	for kind := kinds[r.Kind].Parent; kind != "" && r.Name != ""; kind = kinds[kind].Parent {
		shape, _ := kinds[kind].Names[0].Parameters()
		held = append(held, Resource{Kind: kind, Name: strings.Join(parts[:len(shape)], "/")})
	}
	return held
}

// A template names a resource where the scope selects each of its parameters as a string or a list of strings.
func selects(scope map[string]Selector, template Template) bool {
	list, _ := template.Parameters()
	return !slices.ContainsFunc(list, func(name string) bool {
		s, ok := scope[name]
		return !ok || !slices.Contains([]string{"", "string", "array"}, s.Type)
	})
}

// ActsOn lists, unnamed, a resource of each kind whose names an operation selecting scope can give.
func ActsOn(kinds map[string]ResourceKind, scope map[string]Selector) []Resource {
	var kinded []Resource
	for _, kind := range slices.Sorted(maps.Keys(kinds)) {
		if slices.ContainsFunc(kinds[kind].Names, func(template Template) bool { return selects(scope, template) }) {
			kinded = append(kinded, Resource{Kind: kind})
		}
	}
	return kinded
}

// NameResources leaves a resource unnamed where a value is missing or is no real name, holding a / outside a path or an
// empty, . or .. segment, and drops a resource holding another named one, as the request acts on the one it holds.
func NameResources(kinds map[string]ResourceKind, scope map[string]Selector, parameters map[string]any) []Resource {
	var named []Resource
	seen := map[Resource]bool{}
	for _, kind := range slices.Sorted(maps.Keys(kinds)) {
		k := kinds[kind]
		for _, template := range k.Names {
			if !selects(scope, template) {
				continue
			}
			list, path := template.Parameters()
			combinations := [][]string{nil}
			for i, parameter := range list {
				values := []any{parameters[parameter]}
				if elements, ok := parameters[parameter].([]any); ok || parameters[parameter] == nil && scope[parameter].Type == "array" {
					values = elements
				}
				var next [][]string
				for _, c := range combinations {
					for _, v := range values {
						s, _ := v.(string)
						if segments := strings.Split(s, "/"); len(segments) > 1 && !(path && i == len(list)-1) || slices.ContainsFunc(segments, func(segment string) bool { return segment == "" || segment == "." || segment == ".." }) {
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
				if !seen[r] {
					seen[r] = true
					named = append(named, r)
				}
			}
		}
	}
	holders := map[Resource]bool{}
	for _, r := range named {
		for _, a := range Ancestors(kinds, r) {
			holders[a] = true
		}
	}
	return slices.DeleteFunc(named, func(r Resource) bool { return holders[r] })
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
