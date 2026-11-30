package scimpostgres

import (
	"bytes"
	"testing"
)

func TestRetiredExternalIDRedactionPreservesTheProjectionBytes(t *testing.T) {
	wire := []byte(` {"ExternalID" : "old\u002did", "Attributes":{"ExternalID":"keep","number":1.234567890123456789},"Other": [1, 2] } `)
	want := []byte(` {"ExternalID" : "", "Attributes":{"ExternalID":"keep","number":1.234567890123456789},"Other": [1, 2] } `)
	indexed := "old-id"
	for _, column := range []*string{&indexed, nil} {
		out, changed, err := redactRetiredExternalID(wire, false, column)
		if err != nil || !changed || !bytes.Equal(out, want) || !bytes.Contains(wire, []byte(`"old\u002did"`)) {
			t.Fatal("redaction changed unrelated bytes or did not clear the external ID", err)
		}
	}
}

func TestRetiredExternalIDRedactionFailsClosedAndSkipsTombstones(t *testing.T) {
	old, empty := "old", ""
	for _, test := range []struct {
		label, raw string
		deleted    bool
		column     *string
	}{
		{"malformed", `{"ExternalID":"old"`, false, nil},
		{"alias", `{"externalId":"old"}`, false, nil},
		{"duplicate", `{"ExternalID":"old","ExternalID":""}`, false, nil},
		{"not string", `{"ExternalID":null}`, false, nil},
		{"missing", `{"Attributes":{}}`, false, nil},
		{"mismatch", `{"ExternalID":"other"}`, false, &old},
		{"live null", `null`, false, nil},
		{"inconsistent tombstone", `null`, true, &old},
	} {
		t.Run(test.label, func(t *testing.T) {
			out, changed, err := redactRetiredExternalID([]byte(test.raw), test.deleted, test.column)
			if err == nil || changed || out != nil {
				t.Fatal("invalid storage did not fail closed")
			}
		})
	}
	for _, test := range []struct {
		raw     string
		deleted bool
	}{
		{`null`, true}, {`{"ExternalID":""}`, false},
	} {
		out, changed, err := redactRetiredExternalID([]byte(test.raw), test.deleted, &empty)
		if err != nil || changed || out != nil {
			t.Fatal("blank external ID or tombstone required a write", err)
		}
	}
}
