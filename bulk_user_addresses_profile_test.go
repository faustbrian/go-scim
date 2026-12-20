package scim_test

import (
	"context"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	scim "github.com/faustbrian/go-scim"
)

func TestBulkUserAddressesSelectedParserRetainsLegacyAndGroupMeaning(t *testing.T) {
	for _, operation := range []string{
		`{"op":"replace","path":"addresses[type eq \"work\"].locality","value":"bulkId:not-a-reference"}`,
		`{"op":"add","value":{"addresses":[{"country":"FI","locality":"bulkId:not-a-reference"}]}}`,
	} {
		body := []byte(bulkEnvelope(`{"method":"PATCH","path":"/Users/original","data":{"schemas":["`+patchURN+`"],"Operations":[`+operation+`]}}`, ""))
		selected, err := scim.ParseBulkWithSchemas(body, scim.BulkSchemaConfig{UserCoreProfile: scim.BulkUserAddressesV1}, scim.DefaultBulkPolicy(), scim.DefaultLimits())
		if err != nil || len(selected.Operations()) != 1 || selected.Operations()[0].Error != nil {
			t.Fatal("explicit addresses planner must retain a valid child", err)
		}
		if resolved, err := selected.ResolveOperation(0, nil); err != nil || resolved.Error != nil || len(resolved.Dependencies) != 0 {
			t.Fatal("resolution lost the selected core or treated address strings as references", err)
		}
		legacy, err := scim.ParseBulk(body, nil, scim.DefaultBulkPolicy(), scim.DefaultLimits())
		if err != nil || legacy.Operations()[0].Error == nil || legacy.Operations()[0].Error.SCIMType() != "invalidPath" || string(legacy.CanonicalRequest()) != string(selected.CanonicalRequest()) {
			t.Fatal("profile selection must not reinterpret legacy children or canonical request identity", err)
		}
	}
	body := []byte(bulkEnvelope(`{"method":"PATCH","path":"/Groups/original","data":{"schemas":["`+patchURN+`"],"Operations":[{"op":"add","path":"addresses","value":[{"country":"FI"}]}]}}`, ""))
	plan, err := scim.ParseBulkWithSchemas(body, scim.BulkSchemaConfig{UserCoreProfile: scim.BulkUserAddressesV1}, scim.DefaultBulkPolicy(), scim.DefaultLimits())
	if err != nil || plan.Operations()[0].Error == nil || plan.Operations()[0].Error.SCIMType() != "invalidPath" {
		t.Fatal("selected User addresses must not widen Group paths", err)
	}
	if _, err := scim.ParseBulkWithSchemas(body, scim.BulkSchemaConfig{UserCoreProfile: 255}, scim.DefaultBulkPolicy(), scim.DefaultLimits()); err == nil {
		t.Fatal("unknown core profile must not plan a request")
	}
}

func TestBulkUserAddressesSelectedExecutionKeepsExistingPipeline(t *testing.T) {
	f := newProtocolFixture(t)
	credential := authentication.NewBearerCredential("fixture-connection")
	request := scim.Request{Operation: scim.UserCreate, Credential: credential, ContentType: "application/scim+json", Body: []byte(userBody("SelectedBulkAddress", `,"addresses":[{"type":"work","country":"FI","locality":"Espoo"}]`))}
	created, err := f.service.ExecuteBulkChildWithProfile(context.Background(), request, scim.BulkUserAddressesV1)
	if err != nil || created.Status != 201 {
		t.Fatal("selected Bulk create rejected valid addresses", err)
	}
	id := object(t, created.Body)["id"].(string)
	patch := scim.Request{Operation: scim.UserPatch, ResourceID: id, IfMatch: created.ETag, Credential: credential, ContentType: "application/scim+json", Body: []byte(patchBody(`{"op":"replace","path":"addresses[type eq \"work\"].locality","value":"Helsinki"}`))}
	updated, err := f.service.ExecuteBulkChildWithProfile(context.Background(), patch, scim.BulkUserAddressesV1)
	if err != nil || updated.Status != 200 || updated.ETag == created.ETag {
		t.Fatal("selected Bulk PATCH did not use the ordinary atomic User pipeline", err)
	}
	patch.IfMatch = updated.ETag
	patch.Body = []byte(patchBody(`{"op":"replace","path":"displayName","value":"Must roll back"},{"op":"replace","path":"addresses[type eq \"work\"].country","value":"USA"}`))
	out, err := f.service.ExecuteBulkChildWithProfile(context.Background(), patch, scim.BulkUserAddressesV1)
	assertProtocolError(t, out, err, 400, "invalidValue")
	if got := f.call(t, scim.UserGet, id, "", ""); got.ETag != updated.ETag || string(got.Body) != string(updated.Body) {
		t.Fatal("failed selected child changed ordinary User representation")
	}
	patch.Body = []byte(patchBody(`{"op":"replace","path":"displayName","value":"Denied"}`))
	out, err = f.service.ExecuteBulkChild(context.Background(), patch)
	assertProtocolError(t, out, err, 503, "")
	patch.Credential = authentication.NewBearerCredential("fixture-other-connection")
	out, err = f.service.ExecuteBulkChildWithProfile(context.Background(), patch, scim.BulkUserAddressesV1)
	if err == nil || len(out.Body) != 0 {
		t.Fatal("selected profile bypassed existing authenticated connection authority")
	}
	patch.Credential = credential
	out, err = f.service.ExecuteBulkChildWithProfile(context.Background(), patch, 255)
	assertProtocolError(t, out, err, 400, "invalidValue")
}
