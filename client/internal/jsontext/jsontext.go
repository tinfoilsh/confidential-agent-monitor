// Package jsontext writes JSON for people and scripts to read: fields in the order the Perimeter sent them, and
// everything outside printable ASCII escaped.
package jsontext

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"
)

const (
	indentation = "  "
	// The last code point that one \u escape holds; those above take a surrogate pair.
	lastBasicPlane = 0xFFFF
)

// Indent writes a JSON value over several lines, indented by two spaces.
func Indent(value []byte) (string, error) { return write(value, true) }

// Line writes a JSON value on one line.
func Line(value []byte) (string, error) { return write(value, false) }

func write(value []byte, indent bool) (string, error) {
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.UseNumber()
	var out strings.Builder
	if err := writeValue(&out, decoder, indent, 0); err != nil {
		return "", err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return "", errors.New("invalid JSON from the Perimeter")
	}
	return out.String(), nil
}

// writeValue writes the decoder's next value, which is nested depth deep.
func writeValue(out *strings.Builder, decoder *json.Decoder, indent bool, depth int) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	switch token := token.(type) {
	case json.Delim:
		out.WriteString(token.String())
		count := 0
		for ; decoder.More(); count++ {
			switch {
			case indent && count > 0:
				out.WriteString(",\n" + strings.Repeat(indentation, depth+1))
			case indent:
				out.WriteString("\n" + strings.Repeat(indentation, depth+1))
			case count > 0:
				out.WriteString(", ")
			}
			if token == '{' {
				name, err := decoder.Token()
				if err != nil {
					return err
				}
				writeString(out, name.(string))
				out.WriteString(": ")
			}
			if err := writeValue(out, decoder, indent, depth+1); err != nil {
				return err
			}
		}
		if _, err := decoder.Token(); err != nil {
			return err
		}
		if indent && count > 0 {
			out.WriteString("\n" + strings.Repeat(indentation, depth))
		}
		out.WriteString(map[json.Delim]string{'{': "}", '[': "]"}[token])
	case string:
		writeString(out, token)
	case json.Number:
		out.WriteString(token.String())
	case bool:
		fmt.Fprint(out, token)
	case nil:
		out.WriteString("null")
	}
	return nil
}

func writeString(out *strings.Builder, text string) {
	out.WriteByte('"')
	for _, r := range text {
		switch {
		case r == '"' || r == '\\':
			out.WriteByte('\\')
			out.WriteRune(r)
		case r == '\n':
			out.WriteString(`\n`)
		case r == '\r':
			out.WriteString(`\r`)
		case r == '\t':
			out.WriteString(`\t`)
		case r == '\b':
			out.WriteString(`\b`)
		case r == '\f':
			out.WriteString(`\f`)
		case r >= ' ' && r <= '~':
			out.WriteRune(r)
		case r > lastBasicPlane:
			high, low := utf16.EncodeRune(r)
			fmt.Fprintf(out, `\u%04x\u%04x`, high, low)
		default:
			fmt.Fprintf(out, `\u%04x`, r)
		}
	}
	out.WriteByte('"')
}
