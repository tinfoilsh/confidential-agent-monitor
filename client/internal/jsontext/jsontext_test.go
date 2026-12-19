package jsontext

import "testing"

func TestText(t *testing.T) {
	source := "{\"b\": [], \"a\": {}, \"text\": \"tab\\there \\\"quoted\\\" back\\\\slash \\u003ctag> & \u00e9 \U0001F600 \u007f \\u0001\", \"n\": [1, -2, 3.5, 1e+21, true, null], \"nested\": {\"z\": [{\"k\": \"v\"}, []]}}"
	want := "{\n  \"b\": [],\n  \"a\": {},\n  \"text\": \"tab\\there \\\"quoted\\\" back\\\\slash <tag> & \\u00e9 \\ud83d\\ude00 \\u007f \\u0001\",\n  \"n\": [\n    1,\n    -2,\n    3.5,\n    1e+21,\n    true,\n    null\n  ],\n  \"nested\": {\n    \"z\": [\n      {\n        \"k\": \"v\"\n      },\n      []\n    ]\n  }\n}"
	got, err := Indent([]byte(source))
	if err != nil || got != want {
		t.Errorf("Indent = %v\n%s\nwant\n%s", err, got, want)
	}
	line := "{\"b\": [], \"a\": {}, \"text\": \"tab\\there \\\"quoted\\\" back\\\\slash <tag> & \\u00e9 \\ud83d\\ude00 \\u007f \\u0001\", \"n\": [1, -2, 3.5, 1e+21, true, null], \"nested\": {\"z\": [{\"k\": \"v\"}, []]}}"
	if got, err := Line([]byte(source)); err != nil || got != line {
		t.Errorf("Line = %v\n%s\nwant\n%s", err, got, line)
	}
	for _, scalar := range []string{`"text"`, `12`, `null`, `[]`, `{}`} {
		if got, err := Indent([]byte(scalar)); err != nil || got != scalar {
			t.Errorf("Indent(%s) = %q, %v", scalar, got, err)
		}
	}
	for _, invalid := range []string{``, `{"a": 1`, `{"a": 1} trailing`, `[1,]`} {
		if got, err := Indent([]byte(invalid)); err == nil {
			t.Errorf("Indent(%q) = %q", invalid, got)
		}
	}
}
