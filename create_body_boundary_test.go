package scim_test

import (
	"testing"

	"github.com/faustbrian/go-scim"
)

// TestCreateBodyRefusesEachInvalidEnvelope refuses each schemas and
// extension envelope defect of a Users create with 400 invalidValue, admits
// a null externalId, and refuses erasing an immutable member with null.
func TestCreateBodyRefusesEachInvalidEnvelope(t *testing.T) {
	f := configuredProtocolFixture(t, extensionConfig)
	core := `"` + userURN + `"`
	for name, body := range map[string]string{
		"no schemas":                `{"userName":"a"}`,
		"schemas not a list":        `{"schemas":"` + userURN + `","userName":"a"}`,
		"empty schemas":             `{"schemas":[],"userName":"a"}`,
		"non-string schema":         `{"schemas":[1],"userName":"a"}`,
		"repeated schema":           `{"schemas":[` + core + `,` + core + `],"userName":"a"}`,
		"unknown schema":            `{"schemas":[` + core + `,"urn:example:unknown"],"userName":"a"}`,
		"core schema missing":       `{"schemas":["` + extensionURN + `"],"userName":"a"}`,
		"non-string externalId":     `{"schemas":[` + core + `],"userName":"a","externalId":1}`,
		"extension data undeclared": `{"schemas":[` + core + `],"userName":"a","` + extensionURN + `":{"rank":1}}`,
		"extension data flat":       `{"schemas":[` + core + `,"` + extensionURN + `"],"userName":"a","` + extensionURN + `":"flat"}`,
		"unknown extension member":  `{"schemas":[` + core + `,"` + extensionURN + `"],"userName":"a","` + extensionURN + `":{"unknown":1}}`,
	} {
		f.deny(t, scim.Request{Operation: scim.UserCreate, Body: []byte(body)}, 400, "invalidValue")
		if len(f.store.resources) != 0 {
			t.Fatal("an invalid create reached the store", name)
		}
	}
	created := f.call(t, scim.UserCreate, "", "", `{"schemas":[`+core+`],"userName":"nullexternal","externalId":null}`)
	// An immutable extension member cannot be erased by replacing it with null.
	extended := f.call(t, scim.UserCreate, "", "", `{"schemas":[`+core+`,"`+extensionURN+`"],"userName":"immutable","`+extensionURN+`":{"code":"A"}}`)
	id := object(t, extended.Body)["id"].(string)
	f.deny(t, scim.Request{Operation: scim.UserReplace, ResourceID: id, IfMatch: extended.ETag, Body: []byte(`{"schemas":[` + core + `,"` + extensionURN + `"],"userName":"immutable","` + extensionURN + `":{"code":null}}`)}, 400, "mutability")
	if object(t, created.Body)["externalId"] != nil {
		t.Fatal("a null externalId was stored", string(created.Body))
	}
}
