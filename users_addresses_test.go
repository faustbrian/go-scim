package scim_test

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	scim "github.com/faustbrian/go-scim"
)

const addressFixture = `[{"formatted":"100 Main Street\nHelsinki 00100","streetAddress":"100 Main Street","locality":"Helsinki","region":"Uusimaa","postalCode":"00100","country":"FI","type":"work","primary":true},{"locality":"Turku","country":"FI","type":"home"}]`

func TestUsersAddressesDiscovery(t *testing.T) {
	f := newProtocolFixture(t)
	doc := object(t, f.call(t, scim.SchemaGet, userURN, "", "").Body)
	for _, value := range doc["attributes"].([]any) {
		attribute := value.(map[string]any)
		if attribute["name"] != "addresses" {
			continue
		}
		if attribute["type"] != "complex" || attribute["multiValued"] != true || attribute["required"] != false || attribute["mutability"] != "readWrite" || attribute["returned"] != "default" || attribute["uniqueness"] != "none" {
			t.Fatalf("address descriptor disagrees with its runtime: %#v", attribute)
		}
		children := attribute["subAttributes"].([]any)
		want := map[string]string{"formatted": "string", "streetAddress": "string", "locality": "string", "region": "string", "postalCode": "string", "country": "string", "type": "string", "primary": "boolean"}
		if len(children) != len(want) {
			t.Fatal("address subattribute catalog is incomplete")
		}
		for _, child := range children {
			field := child.(map[string]any)
			if want[field["name"].(string)] != field["type"] || field["multiValued"] != false || field["required"] != false || field["caseExact"] != false || field["mutability"] != "readWrite" || field["returned"] != "default" || field["uniqueness"] != "none" {
				t.Fatalf("invalid address child descriptor: %#v", field)
			}
			if field["name"] == "type" && !reflect.DeepEqual(field["canonicalValues"], []any{"work", "home", "other"}) {
				t.Fatal("address type suggestions do not match RFC7643")
			}
		}
		return
	}
	t.Fatal("core User addresses are absent from discovery")
}

func TestUsersAddressesLifecycleAndAtomicDenial(t *testing.T) {
	f := newProtocolFixture(t)
	created := f.call(t, scim.UserCreate, "", "", userBody("AddressPerson", `,"addresses":`+addressFixture))
	id := object(t, created.Body)["id"].(string)
	if got := f.call(t, scim.UserGet, id, "", ""); !bytes.Equal(got.Body, created.Body) || got.ETag != created.ETag {
		t.Fatal("created addresses did not roundtrip with their original version")
	}
	patched := f.call(t, scim.UserPatch, id, created.ETag, patchBody(`{"op":"replace","path":"addresses[type eq \"HOME\"].locality","value":"Tampere"},{"op":"replace","path":"addresses[type eq \"home\"].primary","value":true}`))
	addresses := object(t, patched.Body)["addresses"].([]any)
	if len(addresses) != 2 || addresses[0].(map[string]any)["primary"] != false || addresses[1].(map[string]any)["primary"] != true || addresses[1].(map[string]any)["locality"] != "Tampere" || patched.ETag == created.ETag {
		t.Fatal("selected address PATCH did not preserve primary semantics and versioning")
	}
	f.deny(t, scim.Request{Operation: scim.UserPatch, ResourceID: id, IfMatch: created.ETag, Body: []byte(patchBody(`{"op":"remove","path":"addresses"}`))}, 412, "")
	f.deny(t, scim.Request{Operation: scim.UserPatch, ResourceID: id, IfMatch: patched.ETag, Body: []byte(patchBody(`{"op":"replace","path":"addresses[type eq \"home\"].locality","value":"Must roll back"},{"op":"remove","path":"userName"}`))}, 400, "mutability")
	f.deny(t, scim.Request{Operation: scim.UserPatch, ResourceID: id, IfMatch: patched.ETag, Body: []byte(patchBody(`{"op":"replace","path":"addresses[type eq \"home\"].locality","value":"Must roll back"},{"op":"replace","path":"addresses[type eq \"work\"].country","value":"USA"}`))}, 400, "invalidValue")
	if after := f.call(t, scim.UserGet, id, "", ""); !bytes.Equal(after.Body, patched.Body) || after.ETag != patched.ETag {
		t.Fatal("denied address PATCH changed stored state or version")
	}
	replaced := f.call(t, scim.UserReplace, id, patched.ETag, userBody("AddressPerson", `,"addresses":[{"type":"other","formatted":"New postal destination"}]`))
	if len(object(t, replaced.Body)["addresses"].([]any)) != 1 || replaced.ETag == patched.ETag {
		t.Fatal("replacement did not replace the complete address set")
	}
	omitted := f.call(t, scim.UserReplace, id, replaced.ETag, userBody("AddressPerson", ""))
	if object(t, omitted.Body)["addresses"] != nil {
		t.Fatal("replace retained omitted addresses")
	}
	f.call(t, scim.UserDelete, id, omitted.ETag, "")
	f.deny(t, scim.Request{Operation: scim.UserGet, ResourceID: id}, 404, "")
}

func TestUsersAddressesListAndSearch(t *testing.T) {
	f := newProtocolFixture(t)
	for _, item := range []struct{ name, addresses string }{
		{"AddressA", `[{"locality":"Zurich","country":"CH","type":"home"},{"locality":"Helsinki","country":"FI","type":"work","primary":true}]`},
		{"AddressB", `[{"locality":"Tampere","country":"FI","type":"work","primary":true}]`},
		{"AddressC", `[{"locality":"Turku","country":"FI","type":"work"}]`},
	} {
		f.call(t, scim.UserCreate, "", "", userBody(item.name, `,"addresses":`+item.addresses))
	}
	query := scim.Query{Filter: `addresses[type eq "WORK" and country eq "fi"]`, SortBy: "addresses.locality", StartIndex: 2, Count: intPtr(1), Attributes: "userName,addresses.locality"}
	listed := f.execute(t, scim.Request{Operation: scim.UserList, Query: query})
	search := f.call(t, scim.UserSearch, "", "", `{"schemas":["`+searchURN+`"],"filter":"addresses[type eq \"WORK\" and country eq \"fi\"]","sortBy":"addresses.locality","startIndex":2,"count":1,"attributes":["userName","addresses.locality"]}`)
	if !bytes.Equal(listed.Body, search.Body) {
		t.Fatal("address POST search diverged from GET list")
	}
	page := object(t, listed.Body)
	resources := page["Resources"].([]any)
	if page["totalResults"] != float64(3) || page["startIndex"] != float64(2) || page["itemsPerPage"] != float64(1) || len(resources) != 1 {
		t.Fatal("address query did not retain exact snapshot pagination")
	}
	user := resources[0].(map[string]any)
	address := user["addresses"].([]any)[0].(map[string]any)
	if user["userName"] != "AddressB" || address["locality"] != "Tampere" || address["country"] != nil || address["type"] != nil || user["meta"].(map[string]any)["version"] == "" {
		t.Fatal("primary address sorting or subattribute projection is incorrect")
	}
}

func TestUsersAddressesRejectMalformedDataWithoutWideningExtensions(t *testing.T) {
	f := newProtocolFixture(t)
	f.call(t, scim.UserCreate, "", "", userBody("ValidAddress", `,"addresses":[{"country":"fi"}]`))
	for _, addresses := range []string{`"not-an-array"`, `[{"locality":42}]`, `[{"primary":true},{"primary":true}]`, `[{"country":"USA"}]`, `[{"country":"F1"}]`, `[{"country":"F"}]`, `[{"country":"ＦＩ"}]`, `[{"country":" FI"}]`, `[{"country":"FI"},{"country":"fi","primary":false}]`} {
		beforeMaps, beforePrepares := f.mapper.calls, f.store.prepares
		f.deny(t, scim.Request{Operation: scim.UserCreate, Body: []byte(userBody("DeniedAddress", `,"addresses":`+addresses))}, 400, "invalidValue")
		if f.mapper.calls != beforeMaps || f.store.prepares != beforePrepares {
			t.Fatal("invalid address reached mapping or store admission")
		}
	}
	beforeMaps, beforePrepares := f.mapper.calls, f.store.prepares
	f.deny(t, scim.Request{Operation: scim.UserCreate, Body: []byte(userBody("AliasAddress", `,"addresses":[{"country":"FI","Country":"SE"}]`))}, 400, "invalidSyntax")
	if f.mapper.calls != beforeMaps || f.store.prepares != beforePrepares {
		t.Fatal("case-alias address country reached mapping or store admission")
	}
	f.deny(t, scim.Request{Operation: scim.UserList, Query: scim.Query{Filter: `addresses.missing eq "private"`}}, 400, "invalidFilter")
	extension := scim.Schema{ID: "urn:example:address-profile:unrelated", Name: "Unrelated", Attributes: []scim.Attribute{{Name: "country", Type: "string", Mutability: "readWrite", Returned: "default", Uniqueness: "none"}}}
	configured := configuredProtocolFixture(t, func(c *scim.Config) { c.Extensions = []scim.Schema{extension} })
	body, err := json.Marshal(map[string]any{"schemas": []string{userURN, extension.ID}, "userName": "ExtensionCountry", extension.ID: map[string]any{"country": "Not a core address country"}})
	if err != nil {
		t.Fatal(err)
	}
	configured.call(t, scim.UserCreate, "", "", string(body))
}

func TestUsersAddressesStoredCountryFailsClosed(t *testing.T) {
	f := newProtocolFixture(t)
	created := f.call(t, scim.UserCreate, "", "", userBody("StoredAddress", `,"addresses":[{"country":"FI"}]`))
	id := object(t, created.Body)["id"].(string)
	for key, resource := range f.store.resources {
		if resource.ID == id {
			resource.Attributes["addresses"].([]any)[0].(map[string]any)["country"] = "USA"
			f.store.resources[key] = resource
		}
	}
	f.deny(t, scim.Request{Operation: scim.UserGet, ResourceID: id}, 503, "")
	f.deny(t, scim.Request{Operation: scim.UserList, Query: scim.Query{Count: intPtr(0)}}, 503, "")
}
