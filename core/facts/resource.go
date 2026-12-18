package facts

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
)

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

// A kind of resource that requests name, such as a repository, by any of its Names, templates of one shape such as
// {owner}/{repo}, where a last parameter written {path*} takes a value that may hold /.
type ResourceKind struct {
	Names []string `json:"names"`
	// The kind with the longest name template that starts this kind's first, whose resources hold this kind's.
	Parent string `json:"-"`
	// Each name's parameters, and whether the last takes a value that may hold /.
	Parameters [][]string `json:"-"`
	Path       bool       `json:"-"`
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
		for _, name := range k.Names {
			parts, err := CompilePath(name, "/")
			var parameters []string
			for _, p := range parts {
				valid = valid && p.Name != "" && p.Prefix+p.Suffix == ""
				parameters = append(parameters, p.Name)
			}
			valid = valid && err == nil && len(parts) != 0 && (k.Parameters == nil || len(parameters) == len(k.Parameters[0]) && parts[len(parts)-1].Rest == k.Path)
			if !valid {
				break
			}
			k.Parameters, k.Path = append(k.Parameters, parameters), parts[len(parts)-1].Rest
		}
		if !valid {
			return fmt.Errorf("resource kind %s needs name templates of one shape and a reach of public or recipient if any", kind)
		}
		decoded[kind] = k
	}
	for kind, k := range decoded {
		var parents []string
		longest := 0
		for _, other := range slices.Sorted(maps.Keys(decoded)) {
			for _, t := range decoded[other].Names {
				if !strings.HasPrefix(k.Names[0], t+"/") || len(t) < longest {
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
func (kinds Kinds) Ancestors(r Resource) []Resource {
	var held []Resource
	parts := strings.Split(r.Name, "/")
	for kind := kinds[r.Kind].Parent; kind != "" && r.Name != ""; kind = kinds[kind].Parent {
		held = append(held, Resource{Kind: kind, Name: strings.Join(parts[:len(kinds[kind].Parameters[0])], "/")})
	}
	return held
}

// A name template's parameters name a resource where the scope selects each as a string or a list of strings.
func selects(scope map[string]Selector, parameters []string) bool {
	return !slices.ContainsFunc(parameters, func(name string) bool {
		s, ok := scope[name]
		return !ok || !slices.Contains([]string{"", "string", "array"}, s.Type)
	})
}

// ActsOn lists, unnamed, a resource of each kind whose names an operation selecting scope can give.
func (kinds Kinds) ActsOn(scope map[string]Selector) []Resource {
	var kinded []Resource
	for _, kind := range slices.Sorted(maps.Keys(kinds)) {
		if slices.ContainsFunc(kinds[kind].Parameters, func(parameters []string) bool { return selects(scope, parameters) }) {
			kinded = append(kinded, Resource{Kind: kind})
		}
	}
	return kinded
}

// NameResources leaves a resource unnamed where a value is missing or is no real name, holding a / outside a path or an
// empty, . or .. segment, and drops a resource holding another named one, as the request acts on the one it holds.
func (kinds Kinds) NameResources(scope map[string]Selector, parameters map[string]any) []Resource {
	var named []Resource
	seen := map[Resource]bool{}
	for _, kind := range slices.Sorted(maps.Keys(kinds)) {
		k := kinds[kind]
		for _, list := range k.Parameters {
			if !selects(scope, list) {
				continue
			}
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
						if segments := strings.Split(s, "/"); len(segments) > 1 && !(k.Path && i == len(list)-1) || slices.ContainsFunc(segments, func(segment string) bool { return segment == "" || segment == "." || segment == ".." }) {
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
		for _, a := range kinds.Ancestors(r) {
			holders[a] = true
		}
	}
	return slices.DeleteFunc(named, func(r Resource) bool { return holders[r] })
}

// MarkReach gives each resource the reach of the nearest of its kind and the kinds holding it that has one, and marks it
// private where one of the private patterns matches the resource of that kind.
func (kinds Kinds) MarkReach(resources []Resource, private []string) []Resource {
	marked := slices.Clone(resources)
	for i, r := range marked {
		held := append([]Resource{r}, kinds.Ancestors(r)...)
		for depth, kind := 0, r.Kind; kind != ""; depth, kind = depth+1, kinds[kind].Parent {
			if marked[i].Reach = kinds[kind].Reach; marked[i].Reach != "" {
				marked[i].Private = depth < len(held) && slices.ContainsFunc(private, func(pattern string) bool {
					return kinds[kind].Matches(pattern, held[depth].Name)
				})
				break
			}
		}
	}
	return marked
}
