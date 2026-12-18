package facts

import (
	"fmt"
	"strings"
)

type PathPart struct {
	Literal, Name, Prefix, Suffix string
	Rest                          bool
}

func CompilePath(pattern string) ([]PathPart, error) {
	if pattern == "*" {
		return nil, nil
	}
	parts := strings.Split(pattern, "/")
	out := make([]PathPart, 0, len(parts))
	for i, part := range parts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "*}") && i == len(parts)-1 {
			name := part[1 : len(part)-2]
			if name == "" {
				return nil, fmt.Errorf("empty path capture")
			}
			out = append(out, PathPart{Name: name, Rest: true})
			continue
		}
		prefix, rest, has := strings.Cut(part, "{")
		if !has {
			out = append(out, PathPart{Literal: part})
			continue
		}
		name, suffix, ok := strings.Cut(rest, "}")
		if !ok || name == "" || strings.ContainsAny(name+suffix, "{}*") {
			return nil, fmt.Errorf("invalid path capture %s", part)
		}
		out = append(out, PathPart{Name: name, Prefix: prefix, Suffix: suffix})
	}
	return out, nil
}
