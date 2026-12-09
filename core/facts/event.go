package facts

import (
	"encoding/json"
	"errors"
)

type Event []byte

type envelope struct {
	Observation
	Invalid string `json:"invalid,omitempty"`
}

func Capture(o Observation, invalid error) Event {
	in := envelope{Observation: o}
	if invalid != nil {
		in.Invalid = invalid.Error()
	}
	in.Parameters = WithoutShared(o.Parameters, o.Shared)
	raw, err := json.Marshal(in)
	if err != nil {
		return Event(`{"invalid":"invalid captured facts"}`)
	}
	return raw
}

func (e Event) Decode() (Observation, error) {
	var in envelope
	err := DecodeNumbers(e, &in)
	if err == nil {
		in.Parameters, err = RestoreShared(in.Parameters, in.Details, in.Shared)
	}
	if err != nil {
		return Observation{}, err
	}
	if in.Invalid != "" {
		return in.Observation, errors.New(in.Invalid)
	}
	return in.Observation, nil
}
