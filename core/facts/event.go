package facts

import (
	"encoding/json"
	"errors"
)

type Event string

type envelope struct {
	Observation
	Invalid string `json:"invalid,omitempty"`
}

func Capture(o Observation, invalid error) Event {
	in := envelope{Observation: o}
	if invalid != nil {
		in.Invalid = invalid.Error()
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return Event(`{"invalid":"invalid captured facts"}`)
	}
	return Event(raw)
}

func (e Event) Decode() (Observation, error) {
	var in envelope
	if err := DecodeNumbers([]byte(e), &in); err != nil {
		return Observation{}, err
	}
	if in.Invalid != "" {
		return in.Observation, errors.New(in.Invalid)
	}
	return in.Observation, nil
}
