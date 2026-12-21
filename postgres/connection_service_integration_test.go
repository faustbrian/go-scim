//go:build integration

package scimpostgres

import (
	"context"
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
)

func TestConnectionServiceNativeLifecycleUsesOriginalOwners(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	native, _ := newManagedConnectionWriteFixture(t, f)
	installManagedDeletionAdmissionFixture(t, f.nativeFixture)
	selected, err := NewConnectionService(native, f.admin)
	if err != nil {
		t.Fatal(err)
	}
	var service scim.ConnectionService = selected
	request := managedConnectionCreateRequest(t, f, "closed-service-provider", "closed-service-create")
	create := scim.ConnectionCreateRequest{OrganizationID: request.OrganizationID, ProviderID: request.ProviderID, Mappings: request.Mappings, IdempotencyKey: request.IdempotencyKey}
	created, err := service.ConnectionCreate(f.ctx, create)
	if err != nil || created.Bearer.Token() == "" || created.TokenID == "" || created.Connection.Version() != 1 {
		t.Fatal("root create lost original reveal and native identity", err)
	}
	id := created.Connection.Scope().ProviderConnectionID
	replayed, err := service.ConnectionCreate(f.ctx, create)
	if err != nil || replayed.Connection.Scope() != created.Connection.Scope() || replayed.Connection.Version() != 1 || replayed.Bearer.Token() != "" || replayed.TokenID != "" {
		t.Fatal("root replay repeated issuance or lost native original", err)
	}
	changed := create
	changed.ProviderID = "changed-provider"
	var conflict identity.ConflictError
	if got, err := service.ConnectionCreate(f.ctx, changed); !errors.As(err, &conflict) || got.Connection.Version() != 0 || got.Bearer.Token() != "" {
		t.Fatal("root create changed original keyed intent", err)
	}
	get, err := service.ConnectionGet(f.ctx, scim.ConnectionGetRequest{ConnectionID: id})
	if err != nil || get.Connection.Scope() != created.Connection.Scope() || get.Connection.Version() != 1 {
		t.Fatal("root get lost scoped native projection", err)
	}
	page, err := service.ConnectionList(f.ctx, scim.ConnectionListRequest{OrganizationID: f.organization, Limit: 1})
	if err != nil || len(page.Connections) != 1 || page.Connections[0].Scope().ProviderConnectionID != id || page.NextCursor != "" {
		t.Fatal("root list lost bounded native page", err)
	}
	path, err := scim.ParseMappingPath("displayName", nil, f.config.Limits)
	if err != nil {
		t.Fatal(err)
	}
	mappings, err := scim.NewMappingSet(append(created.Connection.Mappings().Entries(), scim.Mapping{Source: path, Target: f.config.DisplayNameField, Writable: true}))
	if err != nil {
		t.Fatal(err)
	}
	update := scim.ConnectionUpdateRequest{OrganizationID: f.organization, ProviderID: request.ProviderID, ConnectionID: id, ExpectedVersion: 1, Mappings: mappings, DeprovisionPolicy: scim.RemoveMembership, IdempotencyKey: connectionServiceKey(t, "closed-service-update")}
	updated, err := service.ConnectionUpdate(f.ctx, update)
	if err != nil || updated.Connection.Version() != 2 || len(updated.Connection.Mappings().Entries()) != 2 {
		t.Fatal("root update lost actual mapping successor", err)
	}
	if got, err := service.ConnectionUpdate(f.ctx, update); err != nil || got.Connection.Version() != 2 {
		t.Fatal("root update did not recover original", err)
	}
	prepared, err := native.PrepareConnectionRotate(f.ctx, ConnectionRotatePreparationRequest{Authentication: f.admin, ConnectionID: id, ExpectedVersion: 2})
	if err != nil {
		t.Fatal(err)
	}
	rotation := scim.ConnectionRotateRequest{ConnectionID: id, ExpectedVersion: 2, Command: prepared}
	rotated, err := service.ConnectionRotate(f.ctx, rotation)
	if err != nil || rotated.Connection.Version() != 3 || rotated.Bearer.Token() == "" || rotated.TokenID == "" || rotated.TokenID == created.TokenID || rotated.PreviousCredentialID != identity.SubjectID(created.TokenID) || rotated.PreviousBearerDisposition != scim.PreviousBearerRevoked {
		t.Fatal("root rotation lost exact prepared successor", err)
	}
	if got, err := service.ConnectionRotate(f.ctx, rotation); err != nil || got.Connection.Version() != 3 || got.Bearer.Token() != "" || got.TokenID != "" {
		t.Fatal("root rotation retry reissued a bearer", err)
	}
	old := scim.Request{Operation: scim.UserList, Credential: created.Bearer}
	if got, err := native.ExecuteManagedProvisioning(f.ctx, f.tenant, old); err == nil || got.Status != 0 {
		t.Fatal("root rotation left predecessor usable")
	}
	current := scim.Request{Operation: scim.UserList, Credential: rotated.Bearer}
	if got, err := native.ExecuteManagedProvisioning(f.ctx, f.tenant, current); err != nil || got.Status != 200 {
		t.Fatal("root successor cannot use actual native provisioning", err)
	}
	command, err := native.PrepareConnectionTokenRevoke(f.ctx, ConnectionTokenRevokePreparationRequest{Authentication: f.admin, ConnectionID: id, ExpectedVersion: 3, TokenID: rotated.TokenID})
	if err != nil {
		t.Fatal(err)
	}
	revoke := scim.ConnectionTokenRevokeRequest{ConnectionID: id, ExpectedVersion: 3, TokenID: rotated.TokenID, Command: command}
	for range 2 {
		if got, err := service.ConnectionTokenRevoke(f.ctx, revoke); err != nil || got.Propagation != scim.Revoked {
			t.Fatal("root revocation lost exact original propagation", err)
		}
	}
	if got, err := native.ExecuteManagedProvisioning(f.ctx, f.tenant, current); err == nil || got.Status != 0 {
		t.Fatal("root revocation left named bearer usable")
	}
	deletion := scim.ConnectionDeleteRequest{ConnectionID: id, ExpectedVersion: 4}
	deleted, err := service.ConnectionDelete(f.ctx, deletion)
	if err != nil || deleted.Validate() != nil || !deleted.Deletion.LocalAuthorityDenied {
		t.Fatal("root deletion lost original cascade", err)
	}
	if got, err := service.ConnectionDelete(f.ctx, deletion); err != nil || !reflect.DeepEqual(got, deleted) {
		t.Fatal("root deletion did not recover original cascade", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.memberships SET role='member',version=version+1,authorization_version=authorization_version+1 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`, string(f.tenant), string(f.organization), string(f.actor)); err != nil {
		t.Fatal(err)
	}
	if got, err := service.ConnectionGet(f.ctx, scim.ConnectionGetRequest{ConnectionID: id}); err == nil || got.Connection.Version() != 0 {
		t.Fatal("request-bound adapter cached former administrator authority")
	}
	if got, err := service.ConnectionCreate(f.ctx, create); err == nil || got.Connection.Version() != 0 || got.Bearer.Token() != "" {
		t.Fatal("request-bound adapter disclosed original replay after demotion")
	}
}

func TestConnectionServiceCookieReconciliationRetainsTransportAndOriginal(t *testing.T) {
	f, native := managedGroupCreateFixture(t)
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipMigrationSource{Version: 52})
	if _, err := f.pool.Raw().Exec(f.ctx, managedConnectionReconcileResultsSQL); err != nil {
		t.Fatal(err)
	}
	created, err := native.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "closed-service-reconcile", "closed-service-reconcile-create"))
	if err != nil {
		t.Fatal(err)
	}
	auth, token, key := issueManagedUpdateCookie(t, f)
	owner, err := NewManagedConnectionCookieReconciler(native, []session.CSRFKey{key})
	if err != nil {
		t.Fatal(err)
	}
	binding := ConnectionServiceCookieReconciliation{Owner: owner, Authentication: auth, CSRFToken: token, IdempotencyKey: connectionServiceKey(t, "closed-service-reconcile-original")}
	selected, err := NewConnectionServiceWithCookieReconciliation(native, f.admin, binding)
	if err != nil {
		t.Fatal(err)
	}
	selector := scim.ConnectionReconcileRequest{ConnectionID: created.Connection.Scope().ProviderConnectionID, ExpectedVersion: 1, Mode: scim.ConnectionReconcileDryRun, Limit: 5}
	base, err := NewConnectionService(native, f.admin)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := base.ConnectionReconcile(f.ctx, selector); err == nil || got != (scim.ConnectionReconcileResult{}) {
		t.Fatal("bearer binding substituted cookie reconciliation")
	}
	original, err := selected.ConnectionReconcile(f.ctx, selector)
	if err != nil || original.Validate(selector, f.config.Limits) != nil || original.Scope != created.Connection.Scope() || original.Examined != 0 {
		t.Fatal("root cookie reconciliation lost native bounded observation", err)
	}
	if got, err := owner.ConnectionReconcileCookie(f.ctx, auth, token, binding.IdempotencyKey, selector); err != nil || got != original {
		t.Fatal("root adapter created a separate original identity", err)
	}
	if got, err := selected.ConnectionReconcile(f.ctx, selector); err != nil || got != original {
		t.Fatal("root cookie retry changed original observation", err)
	}
	selector.Limit++
	if got, err := selected.ConnectionReconcile(f.ctx, selector); err == nil || got != (scim.ConnectionReconcileResult{}) {
		t.Fatal("root cookie binding accepted changed keyed selector")
	}
	selector.Limit--
	missingToken := binding
	missingToken.CSRFToken = session.CSRFToken{}
	denied, err := NewConnectionServiceWithCookieReconciliation(native, f.admin, missingToken)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := denied.ConnectionReconcile(f.ctx, selector); err == nil || got != (scim.ConnectionReconcileResult{}) {
		t.Fatal("root adapter bypassed original cookie synchronizer on recovery")
	}
	foreign := binding
	foreign.Authentication.TenantID = "AAAAAAAAAAAAAAAAAAAAAQ"
	if got, err := NewConnectionServiceWithCookieReconciliation(native, f.admin, foreign); err == nil || got != nil {
		t.Fatal("cross-tenant cookie binding accepted")
	}
	other := *native
	if got, err := NewConnectionServiceWithCookieReconciliation(&other, f.admin, binding); err == nil || got != nil {
		t.Fatal("foreign native reconciler accepted")
	}
	canceled, cancel := context.WithCancel(f.ctx)
	cancel()
	if got, err := selected.ConnectionReconcile(canceled, selector); err == nil || got != (scim.ConnectionReconcileResult{}) {
		t.Fatal("canceled root request disclosed a retained observation")
	}
}

func connectionServiceKey(t *testing.T, raw string) identity.IdempotencyKey {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return key
}
