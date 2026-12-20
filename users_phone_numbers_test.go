package scim_test

import (
	"testing"

	scim "github.com/faustbrian/go-scim"
)

func TestUsersPhoneNumbersDiscovery(t *testing.T) {
	f := newProtocolFixture(t)
	doc := object(t, f.call(t, scim.SchemaGet, userURN, "", "").Body)
	for _, value := range doc["attributes"].([]any) {
		attribute := value.(map[string]any)
		if attribute["name"] != "phoneNumbers" {
			continue
		}
		if attribute["type"] != "complex" || attribute["multiValued"] != true || attribute["mutability"] != "readWrite" || attribute["returned"] != "default" {
			t.Fatalf("phone schema disagrees with runtime: %#v", attribute)
		}
		children := attribute["subAttributes"].([]any)
		if len(children) != 4 || children[0].(map[string]any)["name"] != "value" || children[1].(map[string]any)["name"] != "type" || children[2].(map[string]any)["type"] != "boolean" || children[3].(map[string]any)["name"] != "display" {
			t.Fatal("phone subattribute schema is incomplete")
		}
		canonical := children[1].(map[string]any)["canonicalValues"].([]any)
		if len(canonical) != 6 || canonical[2] != "mobile" {
			t.Fatal("phone canonical type catalog is incomplete")
		}
		return
	}
	t.Fatal("implemented phone numbers absent from discovery")
}

func TestUsersPhoneNumbersLifecycle(t *testing.T) {
	f := newProtocolFixture(t)
	created := f.call(t, scim.UserCreate, "", "", userBody("Phones", `,"phoneNumbers":[{"value":"tel:+1-201-555-0123","type":"work","primary":true},{"value":"tel:+1-201-555-0124","type":"mobile"}]`))
	id := object(t, created.Body)["id"].(string)
	got := f.call(t, scim.UserGet, id, "", "")
	if string(got.Body) != string(created.Body) {
		t.Fatal("phone numbers did not roundtrip")
	}
	patched := f.call(t, scim.UserPatch, id, created.ETag, patchBody(`{"op":"replace","path":"phoneNumbers[type eq \"mobile\"].value","value":"tel:+1-201-555-0125"}`))
	phones := object(t, patched.Body)["phoneNumbers"].([]any)
	if len(phones) != 2 || phones[1].(map[string]any)["value"] != "tel:+1-201-555-0125" || patched.ETag == created.ETag {
		t.Fatalf("filtered phone PATCH failed: %s", patched.Body)
	}
	f.deny(t, scim.Request{Operation: scim.UserPatch, ResourceID: id, IfMatch: created.ETag, Body: []byte(patchBody(`{"op":"remove","path":"phoneNumbers"}`))}, 412, "")
	f.deny(t, scim.Request{Operation: scim.UserPatch, ResourceID: id, IfMatch: patched.ETag, Body: []byte(patchBody(`{"op":"remove","path":"phoneNumbers"},{"op":"remove","path":"userName"}`))}, 400, "mutability")
	if after := f.call(t, scim.UserGet, id, "", ""); string(after.Body) != string(patched.Body) || after.ETag != patched.ETag {
		t.Fatal("denied atomic phone PATCH changed stored state")
	}
	replaced := f.call(t, scim.UserReplace, id, patched.ETag, userBody("Phones", ""))
	if object(t, replaced.Body)["phoneNumbers"] != nil {
		t.Fatal("replace retained omitted phone numbers")
	}
	f.call(t, scim.UserDelete, id, replaced.ETag, "")
	f.deny(t, scim.Request{Operation: scim.UserGet, ResourceID: id}, 404, "")
}

func TestUsersPhoneNumbersQueryAndDenial(t *testing.T) {
	f := newProtocolFixture(t)
	for _, item := range []struct{ name, phones string }{
		{"PhoneA", `[{"value":"tel:+1-201-555-9999","type":"home"},{"value":"tel:+1-201-555-0101","type":"work","primary":true}]`},
		{"PhoneB", `[{"value":"tel:+1-201-555-0102","type":"work","primary":true}]`},
	} {
		f.call(t, scim.UserCreate, "", "", userBody(item.name, `,"phoneNumbers":`+item.phones))
	}
	for _, op := range []scim.Operation{scim.UserList, scim.UserSearch} {
		req := scim.Request{Operation: op, Query: scim.Query{Filter: `phoneNumbers[type eq "WORK" and value sw "tel:+1-201"]`, SortBy: "phoneNumbers", StartIndex: 2, Count: intPtr(1), Attributes: "userName,phoneNumbers.value"}}
		if op == scim.UserSearch {
			req.Query = scim.Query{}
			req.Body = []byte(`{"schemas":["` + searchURN + `"],"filter":"phoneNumbers[type eq \"WORK\" and value sw \"tel:+1-201\"]","sortBy":"phoneNumbers","startIndex":2,"count":1,"attributes":["userName","phoneNumbers.value"]}`)
		}
		page := object(t, f.execute(t, req).Body)
		resources := page["Resources"].([]any)
		if page["totalResults"] != float64(2) || page["itemsPerPage"] != float64(1) || page["startIndex"] != float64(2) || len(resources) != 1 {
			t.Fatalf("phone page totals: %#v", page)
		}
		user := resources[0].(map[string]any)
		phone := user["phoneNumbers"].([]any)[0].(map[string]any)
		if user["userName"] != "PhoneB" || phone["value"] != "tel:+1-201-555-0102" || phone["type"] != nil || phone["primary"] != nil {
			t.Fatalf("primary sort/projection: %#v", user)
		}
	}
	for _, phones := range []string{`"not-an-array"`, `[{"value":42}]`, `[{"primary":true},{"primary":true}]`} {
		f.deny(t, scim.Request{Operation: scim.UserCreate, Body: []byte(userBody("DeniedPhones", `,"phoneNumbers":`+phones))}, 400, "invalidValue")
	}
	f.deny(t, scim.Request{Operation: scim.UserList, Query: scim.Query{Filter: `phoneNumbers.missing eq "private"`}}, 400, "invalidFilter")
}
