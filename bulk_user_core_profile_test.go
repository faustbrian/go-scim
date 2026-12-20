package scim_test

import (
	"context"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	scim "github.com/faustbrian/go-scim"
)

func TestBulkUserCoreProfileRetainsOriginalAddressPathDenial(t *testing.T) {
	body := []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"method":"PATCH","path":"/Users/original","data":{"schemas":["` + patchURN + `"],"Operations":[{"op":"replace","path":"addresses[type eq \"work\"].locality","value":"Helsinki"}]}}]}`)
	legacy, err := scim.ParseBulk(body, nil, scim.DefaultBulkPolicy(), scim.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	selected, err := scim.ParseBulkWithSchemas(body, scim.BulkSchemaConfig{}, scim.DefaultBulkPolicy(), scim.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, plan := range []scim.BulkPlan{legacy, selected} {
		child := plan.Operations()[0]
		if child.Error == nil || child.Error.StatusCode() != 400 || child.Error.SCIMType() != "invalidPath" {
			t.Fatal("ordinary addresses expansion reinterpreted the original Bulk planner")
		}
		if _, err := plan.ResolveOperation(0, nil); err == nil {
			t.Fatal("formerly invalid address child became executable")
		}
	}
}

func TestBulkUserCoreExecutionKeepsNewAddressInputUnselected(t *testing.T) {
	f := newProtocolFixture(t)
	created := f.call(t, scim.UserCreate, "", "", userBody("LegacyBulkTarget", ""))
	id := object(t, created.Body)["id"].(string)
	for _, request := range []scim.Request{
		{Operation: scim.UserCreate, Body: []byte(userBody("BulkAddressCreate", `,"addresses":[{"country":"FI"}]`))},
		{Operation: scim.UserReplace, ResourceID: id, IfMatch: created.ETag, Body: []byte(userBody("LegacyBulkTarget", `,"addresses":[{"country":"FI"}]`))},
		{Operation: scim.UserPatch, ResourceID: id, IfMatch: created.ETag, Body: []byte(patchBody(`{"op":"add","value":{"addresses":[{"country":"FI"}]}}`))},
	} {
		request.Credential = authentication.NewBearerCredential("fixture-connection")
		request.ContentType = "application/scim+json"
		response, err := f.service.ExecuteBulkChild(context.Background(), request)
		if err == nil || response.Status != 0 || len(response.Body) != 0 {
			t.Fatal("original Bulk execution silently selected new addresses input", err)
		}
	}
	if got := f.call(t, scim.UserGet, id, "", ""); got.ETag != created.ETag || string(got.Body) != string(created.Body) {
		t.Fatal("rejected legacy Bulk data changed the ordinary User")
	}
	core := scim.Request{Operation: scim.UserPatch, ResourceID: id, IfMatch: created.ETag, Credential: authentication.NewBearerCredential("fixture-connection"), ContentType: "application/scim+json", Body: []byte(patchBody(`{"op":"replace","path":"displayName","value":"Original Bulk still works"}`))}
	updated, err := f.service.ExecuteBulkChild(context.Background(), core)
	if err != nil || updated.Status != 200 {
		t.Fatal("original Bulk core execution was not preserved", err)
	}
	core.Credential = authentication.NewBearerCredential("fixture-other-connection")
	if out, err := f.service.ExecuteBulkChild(context.Background(), core); err == nil || len(out.Body) != 0 {
		t.Fatal("legacy profile lost connection-scoped execution authority")
	}
	ordinary := f.call(t, scim.UserPatch, id, updated.ETag, patchBody(`{"op":"add","path":"addresses","value":[{"country":"FI"}]}`))
	legacyDelete := scim.Request{Operation: scim.UserDelete, ResourceID: id, IfMatch: ordinary.ETag, Credential: authentication.NewBearerCredential("fixture-connection")}
	out, err := f.service.ExecuteBulkChild(context.Background(), legacyDelete)
	assertProtocolError(t, out, err, 503, "")
	if got := f.call(t, scim.UserGet, id, "", ""); got.ETag != ordinary.ETag || string(got.Body) != string(ordinary.Body) {
		t.Fatal("legacy Bulk truncated a User outside its original core profile")
	}
}

func TestBulkUserCoreExecutionRetainsClosedOperationAndAdmissionFence(t *testing.T) {
	for _, service := range []*scim.UsersService{nil, {}} {
		out, err := service.ExecuteBulkChild(context.Background(), scim.Request{Operation: scim.UserCreate})
		assertProtocolError(t, out, err, 503, "")
	}
	f := newProtocolFixture(t)
	for _, operation := range []scim.Operation{scim.UserGet, scim.GroupCreate, scim.Bulk, scim.ServiceProviderConfig} {
		out, err := f.service.ExecuteBulkChild(context.Background(), scim.Request{Operation: operation})
		assertProtocolError(t, out, err, 501, "")
	}
	request := scim.Request{Operation: scim.UserCreate, Credential: authentication.NewBearerCredential("fixture-connection"), ContentType: "application/scim+json", Body: []byte(userBody("NoBulkReentry", ""))}
	out, err := f.service.ExecuteAdmittedCreate(context.Background(), request, func(ctx context.Context) *scim.Error {
		nested, err := f.service.ExecuteBulkChild(ctx, scim.Request{Operation: scim.UserGet})
		assertProtocolError(t, nested, err, 503, "")
		return nil
	})
	assertProtocolError(t, out, err, 503, "")
	if f.mapper.calls != 0 || f.store.prepares != 0 {
		t.Fatal("Bulk schema selection bypassed existing admission reentry denial")
	}
}
