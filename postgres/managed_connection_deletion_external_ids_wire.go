package scimpostgres

import (
	"bytes"
	"encoding/json"
	"strings"

	identity "github.com/faustbrian/go-identity"
)

// redactRetiredExternalID replaces the original JSON value without
// re-encoding the other fields. Retained timestamps, ETags, numbers and any
// unrecognized projection fields must not change during retirement.
func redactRetiredExternalID(wire []byte, deleted bool, column *string) ([]byte, bool, error) {
	if len(wire) > 131072 || !json.Valid(wire) {
		return nil, false, identity.UnavailableError{}
	}
	if deleted && bytes.Equal(bytes.TrimSpace(wire), []byte("null")) && (column == nil || *column == "") {
		return nil, false, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, false, identity.UnavailableError{}
	}
	var start, end int
	var external string
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		var raw json.RawMessage
		if err != nil || !ok || decoder.Decode(&raw) != nil {
			return nil, false, identity.UnavailableError{}
		}
		if !strings.EqualFold(name, "ExternalID") {
			clear(raw)
			continue
		}
		if name != "ExternalID" || end != 0 || len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &external) != nil {
			clear(raw)
			return nil, false, identity.UnavailableError{}
		}
		end = int(decoder.InputOffset())
		start = end - len(raw)
		matches := start >= 0 && end <= len(wire) && bytes.Equal(wire[start:end], raw)
		clear(raw)
		if !matches {
			return nil, false, identity.UnavailableError{}
		}
	}
	if end == 0 || column != nil && *column != external {
		return nil, false, identity.UnavailableError{}
	}
	if external == "" {
		return nil, false, nil
	}
	out := make([]byte, 0, len(wire)-(end-start)+2)
	out = append(out, wire[:start]...)
	out = append(out, '"', '"')
	out = append(out, wire[end:]...)
	return out, true, nil
}
