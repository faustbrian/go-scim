package scim_test

import (
	"context"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	scim "github.com/faustbrian/go-scim"
)

const employmentBulkProfile = scim.BulkUserEmploymentV1

func TestBulkUserEmploymentSelectedPlanningPreservesFrozenProfiles(t *testing.T) {
	for _, operation := range []string{
		`{"op":"replace","path":"title","value":"bulkId:not-a-reference"}`,
		`{"op":"replace","value":{"title":"Engineer","userType":"Employee"}}`,
	} {
		body := []byte(bulkEnvelope(`{"method":"PATCH","path":"/Users/original","data":{"schemas":["`+patchURN+`"],"Operations":[`+operation+`]}}`, ""))
		selected, err := scim.ParseBulkWithSchemas(body, scim.BulkSchemaConfig{UserCoreProfile: employmentBulkProfile}, scim.DefaultBulkPolicy(), scim.DefaultLimits())
		if err != nil || len(selected.Operations()) != 1 || selected.Operations()[0].Error != nil {
			t.Fatal("explicit employment profile did not plan the ordinary User fields", err)
		}
		if resolved, err := selected.ResolveOperation(0, nil); err != nil || resolved.Error != nil || len(resolved.Dependencies) != 0 {
			t.Fatal("employment strings acquired reference semantics or lost selected paths", err)
		}
		for _, retained := range []scim.BulkUserCoreProfile{scim.BulkUserCoreV1, scim.BulkUserAddressesV1} {
			legacy, err := scim.ParseBulkWithSchemas(body, scim.BulkSchemaConfig{UserCoreProfile: retained}, scim.DefaultBulkPolicy(), scim.DefaultLimits())
			if err != nil || legacy.Operations()[0].Error == nil || legacy.Operations()[0].Error.SCIMType() != "invalidPath" || string(legacy.CanonicalRequest()) != string(selected.CanonicalRequest()) {
				t.Fatal("new selector reinterpreted retained employment denial or request identity", err)
			}
		}
	}
	group := []byte(bulkEnvelope(`{"method":"PATCH","path":"/Groups/original","data":{"schemas":["`+patchURN+`"],"Operations":[{"op":"add","path":"title","value":"Engineer"}]}}`, ""))
	plan, err := scim.ParseBulkWithSchemas(group, scim.BulkSchemaConfig{UserCoreProfile: employmentBulkProfile}, scim.DefaultBulkPolicy(), scim.DefaultLimits())
	if err != nil || plan.Operations()[0].Error == nil || plan.Operations()[0].Error.SCIMType() != "invalidPath" {
		t.Fatal("employment-aware User selection widened Groups", err)
	}
}

func TestBulkUserEmploymentSelectedExecutionRetainsAtomicAndConditionalOwners(t *testing.T) {
	f := newProtocolFixture(t)
	credential := authentication.NewBearerCredential("fixture-connection")
	create := scim.Request{Operation: scim.UserCreate, Credential: credential, ContentType: "application/scim+json", Body: []byte(userBody("SelectedEmployment", `,"title":"Engineer","userType":"Contractor","addresses":[{"type":"work","country":"FI","locality":"Espoo"}]`))}
	created, err := f.service.ExecuteBulkChildWithProfile(context.Background(), create, employmentBulkProfile)
	if err != nil || created.Status != 201 {
		t.Fatal("selected employment Bulk create", err)
	}
	id := object(t, created.Body)["id"].(string)
	patch := scim.Request{Operation: scim.UserPatch, ResourceID: id, IfMatch: created.ETag, Credential: credential, ContentType: "application/scim+json", Body: []byte(patchBody(`{"op":"replace","path":"title","value":"Principal Engineer"},{"op":"replace","path":"userType","value":"Employee"}`))}
	updated, err := f.service.ExecuteBulkChildWithProfile(context.Background(), patch, employmentBulkProfile)
	if err != nil || updated.Status != 200 || updated.ETag == created.ETag || object(t, updated.Body)["title"] != "Principal Engineer" || object(t, updated.Body)["userType"] != "Employee" {
		t.Fatal("selected employment PATCH lost resource data or version", err)
	}
	stale, err := f.service.ExecuteBulkChildWithProfile(context.Background(), patch, employmentBulkProfile)
	assertProtocolError(t, stale, err, 412, "")
	patch.IfMatch = updated.ETag
	patch.Body = []byte(patchBody(`{"op":"replace","path":"title","value":"Must roll back"},{"op":"replace","path":"userType","value":false}`))
	out, err := f.service.ExecuteBulkChildWithProfile(context.Background(), patch, employmentBulkProfile)
	assertProtocolError(t, out, err, 400, "invalidValue")
	for _, retained := range []scim.BulkUserCoreProfile{scim.BulkUserCoreV1, scim.BulkUserAddressesV1} {
		legacy := patch
		legacy.Body = []byte(patchBody(`{"op":"replace","path":"displayName","value":"Must not truncate employment data"}`))
		out, err := f.service.ExecuteBulkChildWithProfile(context.Background(), legacy, retained)
		assertProtocolError(t, out, err, 503, "")
	}
	if got := f.call(t, scim.UserGet, id, "", ""); got.ETag != updated.ETag || string(got.Body) != string(updated.Body) {
		t.Fatal("denied child changed the ordinary User")
	}
	replace := patch
	replace.Operation = scim.UserReplace
	replace.Body = []byte(userBody("SelectedEmployment", `,"title":"Consultant"`))
	replaced, err := f.service.ExecuteBulkChildWithProfile(context.Background(), replace, employmentBulkProfile)
	if err != nil || replaced.Status != 200 || object(t, replaced.Body)["title"] != "Consultant" || object(t, replaced.Body)["userType"] != nil {
		t.Fatal("selected employment replacement retained omitted fields", err)
	}
	remove := scim.Request{Operation: scim.UserDelete, ResourceID: id, IfMatch: replaced.ETag, Credential: authentication.NewBearerCredential("fixture-other-connection")}
	out, err = f.service.ExecuteBulkChildWithProfile(context.Background(), remove, employmentBulkProfile)
	if err == nil || len(out.Body) != 0 {
		t.Fatal("selected employment deletion bypassed existing connection authority")
	}
	remove.Credential = credential
	deleted, err := f.service.ExecuteBulkChildWithProfile(context.Background(), remove, employmentBulkProfile)
	if err != nil || deleted.Status != 204 {
		t.Fatal("selected profile could not delete a stored employment User", err)
	}
}
