package scim_test

import (
	"encoding/json"
	"testing"

	"github.com/faustbrian/go-scim"
)

// TestPatchApplyRefusesEachMissingOrMistypedTarget applies each operation to a
// fresh user and asserts its refusal: absent targets are noTarget, values of
// the wrong shape or duplicates are invalidValue, and changing an immutable
// member is mutability. The stored version never changes.
func TestPatchApplyRefusesEachMissingOrMistypedTarget(t *testing.T) {
	for name, tc := range map[string]struct {
		body      string
		operation string
		scimType  string
	}{
		"remove absent extension member":   {userBody("p", ""), `{"op":"remove","path":"` + extensionURN + `:note"}`, "noTarget"},
		"sub-path of absent multi-valued":  {userBody("p", ""), `{"op":"replace","path":"emails.value","value":"a@example.test"}`, "noTarget"},
		"remove sub of absent complex":     {userBody("p", ""), `{"op":"remove","path":"name.givenName"}`, "noTarget"},
		"selector on absent multi-valued":  {userBody("p", ""), `{"op":"replace","path":"emails[type eq \"work\"].value","value":"a@example.test"}`, "noTarget"},
		"remove absent attribute":          {userBody("p", ""), `{"op":"remove","path":"displayName"}`, "noTarget"},
		"selected add value not an object": {userBody("p", `,"emails":[{"value":"a@example.test","type":"work"}]`), `{"op":"add","path":"emails[type eq \"work\"]","value":"x"}`, "invalidValue"},
		"selected add unknown member":      {userBody("p", `,"emails":[{"value":"a@example.test","type":"work"}]`), `{"op":"add","path":"emails[type eq \"work\"]","value":{"bogus":"x"}}`, "invalidValue"},
		"duplicate values added":           {userBody("p", ""), `{"op":"add","path":"emails","value":[{"value":"a@example.test","type":"work"},{"value":"a@example.test","type":"work"}]}`, "invalidValue"},
		"complex value not an object":      {userBody("p", ""), `{"op":"replace","path":"name","value":"x"}`, "invalidValue"},
		"selected add mistyped member":     {userBody("p", `,"emails":[{"value":"a@example.test","type":"work"}]`), `{"op":"add","path":"emails[type eq \"work\"]","value":{"value":1}}`, "invalidValue"},
		"pathless immutable change":        {`{"schemas":["` + userURN + `","` + extensionURN + `"],"userName":"p","` + extensionURN + `":{"code":"A"}}`, `{"op":"add","value":{"` + extensionURN + `":{"code":"B"}}}`, "mutability"},
	} {
		f := configuredProtocolFixture(t, extensionConfig)
		created := f.call(t, scim.UserCreate, "", "", tc.body)
		id := object(t, created.Body)["id"].(string)
		f.deny(t, scim.Request{Operation: scim.UserPatch, ResourceID: id, IfMatch: created.ETag, Body: []byte(patchBody(tc.operation))}, 400, tc.scimType)
		if got := f.call(t, scim.UserGet, id, "", ""); got.ETag != created.ETag {
			t.Fatal("a refused patch changed the resource", name)
		}
	}
}

// TestPatchApplyCreatesAbsentContainers adds into an absent complex attribute
// and into a declared but absent extension, by path and pathless, and the
// result holds exactly the added value.
func TestPatchApplyCreatesAbsentContainers(t *testing.T) {
	declared := `{"schemas":["` + userURN + `","` + extensionURN + `"],"userName":"c"}`
	for name, tc := range map[string]struct {
		operation string
		check     func(map[string]any) bool
	}{
		"complex sub-path": {`{"op":"add","path":"name.givenName","value":"Ada"}`, func(d map[string]any) bool {
			n, _ := d["name"].(map[string]any)
			return n["givenName"] == "Ada"
		}},
		"declared extension by path": {`{"op":"add","path":"` + extensionURN + `:rank","value":3}`, func(d map[string]any) bool {
			e, _ := d[extensionURN].(map[string]any)
			return e["rank"] == json.Number("3") || e["rank"] == float64(3)
		}},
		"declared extension pathless": {`{"op":"add","value":{"` + extensionURN + `":{"rank":4}}}`, func(d map[string]any) bool {
			e, _ := d[extensionURN].(map[string]any)
			return e["rank"] == json.Number("4") || e["rank"] == float64(4)
		}},
	} {
		f := configuredProtocolFixture(t, extensionConfig)
		created := f.call(t, scim.UserCreate, "", "", declared)
		id := object(t, created.Body)["id"].(string)
		patched := f.call(t, scim.UserPatch, id, created.ETag, patchBody(tc.operation))
		if patched.ETag == created.ETag || !tc.check(object(t, patched.Body)) {
			t.Fatal("an add into an absent container did not apply", name, string(patched.Body))
		}
	}
}

// TestParsePatchRefusesAnUnknownPathlessExtensionMember refuses a pathless
// value naming a member its extension does not declare.
func TestParsePatchRefusesAnUnknownPathlessExtensionMember(t *testing.T) {
	_, err := scim.ParsePatch([]byte(patchBody(`{"op":"add","value":{"`+extensionURN+`":{"unknown":1}}}`)), profileExtension(), scim.DefaultLimits())
	requireSCIMError(t, err, 400, "invalidValue", "an unknown pathless extension member was admitted")
}

// TestParsePatchRefusesOverlappingPathlessTargets refuses a pathless value
// naming the same extension member twice, once qualified and once inside the
// extension object, with the same error in every map iteration order.
func TestParsePatchRefusesOverlappingPathlessTargets(t *testing.T) {
	body := []byte(patchBody(`{"op":"add","value":{"` + extensionURN + `:code":"A","` + extensionURN + `":{"code":"A"}}}`))
	for range 64 {
		_, err := scim.ParsePatch(body, profileExtension(), scim.DefaultLimits())
		requireSCIMError(t, err, 400, "invalidValue", "an overlapping pathless target was admitted")
	}
}
