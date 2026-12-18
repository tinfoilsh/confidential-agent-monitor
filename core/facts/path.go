package facts

import (
	"fmt"
	"strings"

	"github.com/gobwas/glob"
)

type PathPart struct {
	Literal, Name, Prefix, Suffix string
	Rest                          bool
}

func CompilePath(pattern, separator string) ([]PathPart, error) {
	if pattern == "*" {
		return nil, nil
	}
	parts := strings.Split(pattern, separator)
	out := make([]PathPart, 0, len(parts))
	for i, part := range parts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "*}") && i == len(parts)-1 {
			name := part[1 : len(part)-2]
			if name == "" || strings.ContainsAny(name, "{}*") {
				return nil, fmt.Errorf("invalid path capture %s", part)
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

// Glob compiles a pattern where * matches a run of characters other than the separators, ** any run, and nothing else is special.
func Glob(pattern string, separators ...rune) (glob.Glob, error) {
	if strings.ContainsAny(pattern, `?[]{}\`) {
		return nil, fmt.Errorf("pattern %s may use only * and ** as wildcards", pattern)
	}
	return glob.Compile(pattern, separators...)
}

func Match(pattern, name string, separators ...rune) bool {
	g, err := Glob(pattern, separators...)
	return err == nil && g.Match(name)
}

// Specificity counts a pattern's literal characters, which a pattern covering another never has more of.
func Specificity(pattern string) int { return len(pattern) - strings.Count(pattern, "*") }
