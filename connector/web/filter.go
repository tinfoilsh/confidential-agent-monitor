package web

import (
	"bytes"
	"encoding/json/jsontext"
	"io"
	"strconv"
	"strings"
)

// bodyPaths is the tree of JSON pointers a preset reads from a body. A body filtered by it gives the same result
// for each of them as the whole body.
type bodyPaths struct {
	keep     bool
	children map[string]*bodyPaths
	// An array keeps a null for each skipped element before the last index a pointer names.
	elements int
}

func (p *bodyPaths) add(at string) {
	for _, step := range strings.Split(at, "/")[1:] {
		if p.keep {
			return
		}
		if i, err := strconv.Atoi(step); err == nil && i >= 0 && strconv.Itoa(i) == step {
			p.elements = max(p.elements, i+1)
		}
		if p.children[step] == nil {
			p.children[step] = &bodyPaths{children: map[string]*bodyPaths{}}
		}
		p = p.children[step]
	}
	*p = bodyPaths{keep: true}
}

// filterJSON checks all of body and decodes the values paths reaches, holding at most limit bytes of it.
func filterJSON(body []byte, paths *bodyPaths, limit int64) (any, error) {
	f := bodyFilter{jsontext.NewDecoder(bytes.NewBuffer(body), jsontext.AllowDuplicateNames(true)), limit}
	v, err := f.filter(paths)
	if _, end := f.ReadToken(); err != nil || end != io.EOF {
		return nil, errAmbiguousJSON
	}
	return v, nil
}

type bodyFilter struct {
	*jsontext.Decoder
	left int64
}

func (f *bodyFilter) hold(n int) error {
	if f.left -= int64(n); f.left < 0 {
		return errAmbiguousJSON
	}
	return nil
}

func (f *bodyFilter) filter(p *bodyPaths) (any, error) {
	kind := f.PeekKind()
	switch {
	case p == nil:
		return nil, f.SkipValue()
	case p.keep || kind != '{' && kind != '[':
		raw, err := f.ReadValue()
		if err == nil {
			err = f.hold(len(raw))
		}
		if err != nil {
			return nil, err
		}
		return decodeJSON(raw)
	}
	if _, err := f.ReadToken(); err != nil {
		return nil, err
	}
	if kind == '[' {
		array := []any{}
		for i := 0; f.PeekKind() != ']'; i++ {
			var child *bodyPaths
			if i < p.elements {
				child = p.children[strconv.Itoa(i)]
			}
			v, err := f.filter(child)
			if err != nil {
				return nil, err
			}
			if i < p.elements {
				array = append(array, v)
			}
		}
		_, err := f.ReadToken()
		return array, err
	}
	object, seen := map[string]any{}, map[string]bool{}
	for f.PeekKind() != '}' {
		raw, err := f.ReadValue()
		if err == nil {
			err = f.hold(len(raw))
		}
		if err != nil {
			return nil, err
		}
		unquoted, _ := jsontext.AppendUnquote(nil, raw)
		name := string(unquoted)
		folded := strings.Map(fold, name)
		if seen[folded] {
			return nil, errAmbiguousJSON
		}
		seen[folded] = true
		child := p.children[name]
		v, err := f.filter(child)
		if err != nil {
			return nil, err
		}
		if child != nil {
			object[name] = v
		}
	}
	_, err := f.ReadToken()
	return object, err
}
