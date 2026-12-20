package scim_test

import (
	"bytes"
	"testing"

	scim "github.com/faustbrian/go-scim"
)

func TestUsersEmploymentLifecycleAndDenial(t *testing.T) {
	f := newProtocolFixture(t)
	created := f.call(t, scim.UserCreate, "", "", userBody("EmploymentPerson", `,"title":"Engineer","userType":"External collaborator"`))
	id := object(t, created.Body)["id"].(string)
	if got := f.call(t, scim.UserGet, id, "", ""); !bytes.Equal(got.Body, created.Body) {
		t.Fatal("employment descriptors did not roundtrip")
	}
	patched := f.call(t, scim.UserPatch, id, created.ETag, patchBody(`{"op":"replace","path":"title","value":"Principal Engineer"},{"op":"replace","path":"userType","value":"Employee"}`))
	doc := object(t, patched.Body)
	if doc["title"] != "Principal Engineer" || doc["userType"] != "Employee" || patched.ETag == created.ETag {
		t.Fatal("employment PATCH did not preserve the complete new resource/version")
	}
	f.deny(t, scim.Request{Operation: scim.UserPatch, ResourceID: id, IfMatch: patched.ETag, Body: []byte(patchBody(`{"op":"replace","path":"title","value":"Must roll back"},{"op":"replace","path":"userType","value":false}`))}, 400, "invalidValue")
	if got := f.call(t, scim.UserGet, id, "", ""); !bytes.Equal(got.Body, patched.Body) || got.ETag != patched.ETag {
		t.Fatal("invalid employment PATCH changed either attribute or the version")
	}
	replaced := f.call(t, scim.UserReplace, id, patched.ETag, userBody("EmploymentPerson", `,"title":"Consultant"`))
	if object(t, replaced.Body)["userType"] != nil || object(t, replaced.Body)["title"] != "Consultant" {
		t.Fatal("replace retained an omitted employment descriptor")
	}
	f.call(t, scim.UserDelete, id, replaced.ETag, "")
	f.deny(t, scim.Request{Operation: scim.UserGet, ResourceID: id}, 404, "")
}

func TestUsersEmploymentDiscoveryAndQueries(t *testing.T) {
	f := newProtocolFixture(t)
	doc := object(t, f.call(t, scim.SchemaGet, userURN, "", "").Body)
	found := map[string]bool{}
	for _, value := range doc["attributes"].([]any) {
		attribute := value.(map[string]any)
		name := attribute["name"].(string)
		if name != "title" && name != "userType" {
			continue
		}
		if attribute["type"] != "string" || attribute["multiValued"] != false || attribute["required"] != false || attribute["caseExact"] != false || attribute["mutability"] != "readWrite" || attribute["returned"] != "default" || attribute["uniqueness"] != "none" {
			t.Fatalf("employment schema disagrees with runtime: %#v", attribute)
		}
		found[name] = true
	}
	if len(found) != 2 {
		t.Fatal("employment descriptors missing from actual schema discovery")
	}
	f.call(t, scim.UserCreate, "", "", userBody("FirstEmployee", `,"title":"Architect","userType":"Employee"`))
	f.call(t, scim.UserCreate, "", "", userBody("SecondEmployee", `,"title":"Engineer","userType":"EMPLOYEE"`))
	f.call(t, scim.UserCreate, "", "", userBody("Contractor", `,"title":"Designer","userType":"Contractor"`))
	for _, op := range []scim.Operation{scim.UserList, scim.UserSearch} {
		req := scim.Request{Operation: op, Query: scim.Query{Filter: `userType eq "employee"`, SortBy: "title", StartIndex: 2, Count: intPtr(1), Attributes: "title"}}
		if op == scim.UserSearch {
			req.Query = scim.Query{}
			req.Body = []byte(`{"schemas":["` + searchURN + `"],"filter":"userType eq \"employee\"","sortBy":"title","startIndex":2,"count":1,"attributes":["title"]}`)
		}
		page := object(t, f.execute(t, req).Body)
		resources := page["Resources"].([]any)
		if page["totalResults"] != float64(2) || page["startIndex"] != float64(2) || page["itemsPerPage"] != float64(1) || len(resources) != 1 {
			t.Fatalf("employment page lost exact totals: %#v", page)
		}
		resource := resources[0].(map[string]any)
		if resource["title"] != "Engineer" || resource["userType"] != nil || resource["userName"] != nil {
			t.Fatalf("employment filter/sort/projection changed semantics: %#v", resource)
		}
	}
}

func TestUsersEmploymentDoesNotWidenRetainedBulkProfiles(t *testing.T) {
	for _, profile := range []scim.BulkUserCoreProfile{0, scim.BulkUserAddressesV1} {
		body := []byte(bulkEnvelope(`{"method":"PATCH","path":"/Users/original","data":{"schemas":["`+patchURN+`"],"Operations":[{"op":"replace","path":"title","value":"Engineer"}]}}`, ""))
		plan, err := scim.ParseBulkWithSchemas(body, scim.BulkSchemaConfig{UserCoreProfile: profile}, scim.DefaultBulkPolicy(), scim.DefaultLimits())
		if err != nil || len(plan.Operations()) != 1 || plan.Operations()[0].Error == nil || plan.Operations()[0].Error.SCIMType() != "invalidPath" {
			t.Fatal("ordinary employment expansion reinterpreted a retained Bulk core profile", err)
		}
	}
}
