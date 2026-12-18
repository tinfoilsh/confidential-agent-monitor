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

// Resources name the objects a request acts on by kind, such as repositories, each by its values joined by /, such as
// acme/api, in order, with "" for one the request does not say which.
type Resources map[string][]string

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
			return fmt.Errorf("resource kind %s needs name templates of the same number of whole {name} segments, all or none ending in {name*}, and a reach of public or recipient if any", kind)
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

// Holder names the resource of kind holder that holds a named resource of kind, by the start of its name.
func (kinds Kinds) Holder(kind, holder, name string) string {
	if holder == kind {
		return name
	}
	end := -1
	for range len(kinds[holder].Parameters[0]) {
		next := strings.IndexByte(name[end+1:], '/')
		if next < 0 {
			return ""
		}
		end += next + 1
	}
	return name[:end]
}

func (kinds Kinds) holds(holder, kind string) bool {
	for parent := kinds[kind].Parent; parent != ""; parent = kinds[parent].Parent {
		if parent == holder {
			return true
		}
	}
	return false
}

// A name template's parameters name a resource where the scope selects each as a string or a list of strings.
func selects(scope map[string]Selector, parameters []string) bool {
	return !slices.ContainsFunc(parameters, func(name string) bool {
		s, ok := scope[name]
		return !ok || !slices.Contains([]string{"", "string", "array"}, s.Type)
	})
}

// ActsOn names, unnamed, a resource of each kind whose names an operation selecting scope can give.
func (kinds Kinds) ActsOn(scope map[string]Selector) Resources {
	kinded := Resources{}
	for kind, k := range kinds {
		if slices.ContainsFunc(k.Parameters, func(parameters []string) bool { return selects(scope, parameters) }) {
			kinded[kind] = []string{""}
		}
	}
	return kinded
}

// NameResources leaves a resource unnamed where a value is missing or is no real name, holding a / outside a path or an
// empty, . or .. segment, and drops a resource holding another named one, as the request acts on the one it holds.
func (kinds Kinds) NameResources(scope map[string]Selector, parameters map[string]any) Resources {
	named := Resources{}
	for kind, k := range kinds {
		for _, list := range k.Parameters {
			if !selects(scope, list) {
				continue
			}
			combinations := [][]string{nil}
			for i, parameter := range list {
				values := []any{parameters[parameter]}
				if elements, ok := parameters[parameter].([]any); ok || parameters[parameter] == nil && scope[parameter].Type == "array" && scope[parameter].Optional {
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
				name := ""
				if !slices.Contains(values, "") {
					name = strings.Join(values, "/")
				}
				if k.IgnoreCase {
					name = strings.ToLower(name)
				}
				named[kind] = append(named[kind], name)
			}
		}
	}
	for kind, names := range named {
		slices.Sort(names)
		named[kind] = slices.Compact(names)
	}
	for holder, names := range named {
		for kind, held := range named {
			if kinds.holds(holder, kind) {
				names = slices.DeleteFunc(names, func(name string) bool {
					prefix := name + "/"
					i, _ := slices.BinarySearch(held, prefix)
					return name != "" && i < len(held) && strings.HasPrefix(held[i], prefix)
				})
			}
		}
		if named[holder] = names; len(names) == 0 {
			delete(named, holder)
		}
	}
	return named
}
