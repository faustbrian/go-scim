package scimpostgres

import (
	"context"
	"testing"

	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

func TestConnectionServiceRejectsMissingNativeAndUnselectedReconciliation(t *testing.T) {
	if service, err := NewConnectionService(nil, organization.Authentication{}); err == nil || service != nil {
		t.Fatal("missing native owner acquired connection operations")
	}
	var service *ConnectionService
	var contract scim.ConnectionService = service
	ctx := context.Background()
	if _, err := contract.ConnectionCreate(ctx, scim.ConnectionCreateRequest{}); err == nil {
		t.Fatal("nil create succeeded")
	}
	if _, err := contract.ConnectionDelete(ctx, scim.ConnectionDeleteRequest{}); err == nil {
		t.Fatal("nil delete succeeded")
	}
	if _, err := contract.ConnectionGet(ctx, scim.ConnectionGetRequest{}); err == nil {
		t.Fatal("nil get succeeded")
	}
	if _, err := contract.ConnectionList(ctx, scim.ConnectionListRequest{}); err == nil {
		t.Fatal("nil list succeeded")
	}
	if _, err := contract.ConnectionReconcile(ctx, scim.ConnectionReconcileRequest{}); err == nil {
		t.Fatal("unselected reconciliation succeeded")
	}
	if _, err := contract.ConnectionRotate(ctx, scim.ConnectionRotateRequest{}); err == nil {
		t.Fatal("nil rotate succeeded")
	}
	if _, err := contract.ConnectionTokenRevoke(ctx, scim.ConnectionTokenRevokeRequest{}); err == nil {
		t.Fatal("nil revoke succeeded")
	}
	if _, err := contract.ConnectionUpdate(ctx, scim.ConnectionUpdateRequest{}); err == nil {
		t.Fatal("nil update succeeded")
	}
}
