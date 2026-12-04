//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"testing"

	scim "github.com/faustbrian/go-scim"
)

func TestManagedBulkSelectionPreservesExistingOriginalRequests(t *testing.T) {
	v, connection, created, resourceID, _ := managedBulkUserDeleteFixture(t)
	ctx := v.f.ctx
	policy := ManagedGroupBulkPolicy{MaximumMembers: 32, Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy()}
	admit := func(context.Context, scim.ProtocolClient) *scim.Error { return nil }
	group := scim.BulkRequest{
		Credential: connection.Bearer,
		Body:       []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"method":"POST","path":"/Groups","bulkId":"original-group","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Original Group profile"}}]}`),
	}
	deleteUser := managedBulkUserDeleteRequest(t, connection, created, resourceID, true)
	for _, profile := range []struct {
		name    string
		request scim.BulkRequest
		execute func() ([]byte, error)
	}{
		{"Group only", group, func() ([]byte, error) {
			return v.service.ExecuteManagedGroupBulkProtocol(ctx, v.f.tenant, group, policy, admit)
		}},
		{"Group and User DELETE", deleteUser, func() ([]byte, error) {
			return v.service.ExecuteManagedGroupAndUserDeleteBulkProtocol(ctx, v.f.tenant, deleteUser, policy, admit)
		}},
	} {
		t.Run(profile.name, func(t *testing.T) {
			original, err := profile.execute()
			if err != nil || len(original) == 0 {
				t.Fatal("original operation through the existing selector", err)
			}
			replayed, err := v.service.ExecuteManagedBulkProtocol(ctx, v.f.tenant, profile.request,
				ManagedBulkPolicy{Group: policy, UserCreate: true, UserDelete: true}, admit)
			if err != nil || !bytes.Equal(replayed, original) {
				t.Fatal("enabling User POST changed an existing request's original result", err)
			}
		})
	}
}
