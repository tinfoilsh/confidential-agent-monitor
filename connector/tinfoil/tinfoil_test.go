package tinfoil

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/tinfoilsh/confidential-agent-monitor/connector/slots"
)

func TestPrivateHostTakesOwnPlaceholder(t *testing.T) {
	const prefix, placeholder, private = "tfm_", "tfm_tinfoil_abc123", "https://tinfoil.perimeter"
	slot := (&Setup{Enclave: "inference.tinfoil.sh"}).Slot()
	set, err := slots.New([]slots.Slot{slot}, slots.Options{Prefix: prefix})
	if err != nil {
		t.Fatal(err)
	}
	bind := func(header http.Header) error {
		r := httptest.NewRequest(http.MethodPost, private+"/v1/chat/completions", nil)
		r.Header = header
		_, _, _, err := set.Bind(r, private, func(string) string { return placeholder })
		return err
	}
	for name, header := range map[string]http.Header{
		"bearer":    {"Authorization": {"Bearer " + placeholder}},
		"lowercase": {"Authorization": {"bearer " + placeholder}},
		"api key":   {"X-Api-Key": {placeholder}},
	} {
		if bind(header.Clone()) == nil {
			t.Fatalf("%s: the private host bound its own placeholder before it was dropped", name)
		}
		dropOwnPlaceholder(header, slot, placeholder)
		if err := bind(header); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for name, header := range map[string]http.Header{
		"another placeholder": {"Authorization": {"Bearer tfm_github_abc123"}},
		"extra text":          {"Authorization": {"Bearer " + placeholder + "x"}},
		"repeated":            {"Authorization": {"Bearer " + placeholder, "Bearer " + placeholder}},
	} {
		dropOwnPlaceholder(header, slot, placeholder)
		if bind(header) == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	plain := http.Header{"Authorization": {"Bearer perimeter"}}
	dropOwnPlaceholder(plain, slot, placeholder)
	if plain.Get("Authorization") != "Bearer perimeter" {
		t.Fatal("removed a key that is not the placeholder")
	}
	dropOwnPlaceholder(plain, slot, "")
}
