//go:build integration

package scimpostgres

import (
	"bytes"
	"encoding/json"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	scim "github.com/faustbrian/go-scim"
)

func TestNativeUserEmploymentConsumer(t *testing.T) {
	f := newNativeFixture(t)
	created, err := f.service.Execute(f.ctx, scim.Request{Operation: scim.UserCreate, Credential: f.bearer, ContentType: "application/scim+json", IdempotencyKey: "employment-create", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"NativeEmployment","displayName":"Employment target","title":"Engineer","userType":"External collaborator"}`)})
	if err != nil || created.Status != 201 {
		t.Fatal("create employment descriptors through existing native owner", err)
	}
	var resource struct{ ID string }
	if json.Unmarshal(created.Body, &resource) != nil || resource.ID == "" {
		t.Fatal("employment create lost authoritative resource identity")
	}
	f.assertAtomicCreation(t, resource.ID, 1)
	read := scim.Request{Operation: scim.UserGet, Credential: f.bearer, ResourceID: resource.ID}
	if got, err := f.service.Execute(f.ctx, read); err != nil || got.ETag != created.ETag || !bytes.Equal(got.Body, created.Body) {
		t.Fatal("native employment projection did not roundtrip", err)
	}
	patch := scim.Request{Operation: scim.UserPatch, Credential: f.bearer, ResourceID: resource.ID, IfMatch: created.ETag, ContentType: "application/scim+json", IdempotencyKey: "employment-patch", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"title","value":"Principal Engineer"},{"op":"replace","path":"userType","value":"Employee"}]}`)}
	updated, err := f.service.Execute(f.ctx, patch)
	if err != nil || updated.Status != 200 || updated.ETag == created.ETag || !bytes.Contains(updated.Body, []byte(`"title":"Principal Engineer"`)) || !bytes.Contains(updated.Body, []byte(`"userType":"Employee"`)) {
		t.Fatal("native employment PATCH did not preserve both descriptors", err)
	}
	if replay, err := f.service.Execute(f.ctx, patch); err != nil || replay.ETag != updated.ETag || !bytes.Equal(replay.Body, updated.Body) {
		t.Fatal("native employment retry repeated or changed its original mutation", err)
	}
	denied := patch
	denied.IdempotencyKey, denied.IfMatch = "employment-denied", updated.ETag
	denied.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"title","value":"Must roll back"},{"op":"replace","path":"userType","value":false}]}`)
	if out, err := f.service.Execute(f.ctx, denied); protocolStatus(err) != 400 || len(out.Body) != 0 {
		t.Fatal("native employment type denial escaped validation", err)
	}
	if got, err := f.service.Execute(f.ctx, read); err != nil || got.ETag != updated.ETag || !bytes.Equal(got.Body, updated.Body) {
		t.Fatal("denied native employment PATCH changed stored projection or version", err)
	}
	query := scim.Request{Operation: scim.UserList, Credential: f.bearer, Query: scim.Query{Filter: `userType eq "EMPLOYEE"`, SortBy: "title", Attributes: "title"}}
	page, err := f.service.Execute(f.ctx, query)
	var result struct {
		TotalResults int
		Resources    []map[string]any
	}
	if err != nil || json.Unmarshal(page.Body, &result) != nil || result.TotalResults != 1 || len(result.Resources) != 1 || result.Resources[0]["title"] != "Principal Engineer" || result.Resources[0]["userType"] != nil {
		t.Fatal("native employment filter/sort/projection changed semantics", err)
	}
	foreign := read
	foreign.Credential = authentication.NewBearerCredential("foreign-employment-credential-with-bounded-shape")
	if out, err := f.service.Execute(f.ctx, foreign); protocolStatus(err) != 401 || len(out.Body) != 0 {
		t.Fatal("foreign credential disclosed native employment values", err)
	}
	replace := scim.Request{Operation: scim.UserReplace, Credential: f.bearer, ResourceID: resource.ID, IfMatch: updated.ETag, ContentType: "application/scim+json", IdempotencyKey: "employment-replace", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"NativeEmployment","title":"Consultant"}`)}
	replaced, err := f.service.Execute(f.ctx, replace)
	if err != nil || bytes.Contains(replaced.Body, []byte(`"userType"`)) || !bytes.Contains(replaced.Body, []byte(`"title":"Consultant"`)) {
		t.Fatal("native replacement retained omitted employment descriptor", err)
	}
	if out, err := f.service.Execute(f.ctx, scim.Request{Operation: scim.UserDelete, Credential: f.bearer, ResourceID: resource.ID, IfMatch: replaced.ETag}); err != nil || out.Status != 204 {
		t.Fatal("native employment User deletion failed", err)
	}
	if out, err := f.service.Execute(f.ctx, read); protocolStatus(err) != 404 || len(out.Body) != 0 {
		t.Fatal("deleted employment User remained visible", err)
	}
}
