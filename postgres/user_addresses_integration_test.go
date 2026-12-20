//go:build integration

package scimpostgres

import (
	"bytes"
	"encoding/json"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	scim "github.com/faustbrian/go-scim"
)

func TestNativeUserAddressesConsumer(t *testing.T) {
	f := newNativeFixture(t)
	request := scim.Request{Operation: scim.UserCreate, Credential: f.bearer, ContentType: "application/scim+json", IdempotencyKey: "task-core-address-create", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"NativeAddresses","displayName":"Native address target","addresses":[{"locality":"Helsinki","country":"FI","type":"work","primary":true},{"locality":"Turku","country":"FI","type":"home"}]}`)}
	created, err := f.service.Execute(f.ctx, request)
	if err != nil || created.Status != 201 {
		t.Fatal("create addresses through the existing native owner", err)
	}
	var resource struct{ ID string }
	if json.Unmarshal(created.Body, &resource) != nil || resource.ID == "" {
		t.Fatal("native address create lost its original identity")
	}
	f.assertAtomicCreation(t, resource.ID, 1)
	readRequest := scim.Request{Operation: scim.UserGet, Credential: f.bearer, ResourceID: resource.ID}
	if got, err := f.service.Execute(f.ctx, readRequest); err != nil || got.ETag != created.ETag || !bytes.Equal(got.Body, created.Body) {
		t.Fatal("native address create/get lost exact projection or version", err)
	}
	patch := scim.Request{Operation: scim.UserPatch, Credential: f.bearer, ResourceID: resource.ID, IfMatch: created.ETag, ContentType: "application/scim+json", IdempotencyKey: "task-core-address-patch", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"addresses[type eq \"home\"].locality","value":"Tampere"},{"op":"replace","path":"addresses[type eq \"home\"].primary","value":true}]}`)}
	updated, err := f.service.Execute(f.ctx, patch)
	if err != nil || updated.Status != 200 || updated.ETag == created.ETag || !bytes.Contains(updated.Body, []byte(`"locality":"Tampere"`)) {
		t.Fatal("native address PATCH did not commit its exact selected record", err)
	}
	for range 2 {
		if replay, err := f.service.Execute(f.ctx, patch); err != nil || replay.ETag != updated.ETag || !bytes.Equal(replay.Body, updated.Body) {
			t.Fatal("native address PATCH did not replay its original result", err)
		}
	}
	var patches int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands WHERE purpose=$1`, string(scim.UserPatch)).Scan(&patches); err != nil || patches != 1 {
		t.Fatal("exact native address retry duplicated its mutation command", patches, err)
	}
	denied := patch
	denied.IdempotencyKey, denied.IfMatch = "task-core-address-denial", updated.ETag
	denied.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"addresses[type eq \"home\"].locality","value":"Must roll back"},{"op":"replace","path":"addresses[type eq \"work\"].country","value":"USA"}]}`)
	if out, err := f.service.Execute(f.ctx, denied); protocolStatus(err) != 400 || len(out.Body) != 0 {
		t.Fatal("native invalid-country PATCH escaped atomic denial", err)
	}
	if got, err := f.service.Execute(f.ctx, readRequest); err != nil || got.ETag != updated.ETag || !bytes.Equal(got.Body, updated.Body) {
		t.Fatal("denied native PATCH changed the address projection or version", err)
	}
	list := scim.Request{Operation: scim.UserList, Credential: f.bearer, Query: scim.Query{Filter: `addresses[type eq "HOME" and locality eq "tampere"]`, SortBy: "addresses.locality", Attributes: "userName,addresses.locality"}}
	page, err := f.service.Execute(f.ctx, list)
	var results struct {
		TotalResults int
		Resources    []map[string]any
	}
	if err != nil || json.Unmarshal(page.Body, &results) != nil || results.TotalResults != 1 || len(results.Resources) != 1 {
		t.Fatal("native address list lost the actual scoped snapshot", err)
	}
	foreign := readRequest
	foreign.Credential = authentication.NewBearerCredential("foreign-native-address-credential-with-bounded-shape")
	if out, err := f.service.Execute(f.ctx, foreign); protocolStatus(err) != 401 || len(out.Body) != 0 {
		t.Fatal("foreign credential disclosed native addresses", err)
	}
}
