//go:build integration

package scimpostgres

import (
	"context"
	"net"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedConnectionCookieWithdrawalContinuesCommittedUserPages(t *testing.T) {
	f := newManagedReconcileWithdrawalNativeFixturePages(t, true, true, true)
	reconciler, err := NewManagedConnectionCookieMembershipWithdrawalReconciler(f.service, f.cookie.keys)
	if err != nil {
		t.Fatal(err)
	}
	call := func(key string, selector scim.ConnectionReconcileRequest) (scim.ConnectionReconcileResult, error) {
		t.Helper()
		id, err := identity.NewIdempotencyKey([]byte(key))
		if err != nil {
			t.Fatal(err)
		}
		return reconciler.ConnectionReconcileCookie(f.f.ctx, f.request.auth, f.cookie.token, id, selector)
	}
	protected := continuedWithdrawalProtectedSnapshot(t, f)
	first, err := call("page-one", f.request.selector)
	if err != nil || first.Counts.Remove != 1 || first.NextCursor == "" {
		t.Fatal("first actual withdrawal did not expose its retained User continuation", first, err)
	}
	firstSnapshot := publicReconcileWithdrawalSnapshot(t, f)
	if f.protectedSnapshot(t) != f.protected {
		t.Fatal("first page changed its next source or unrelated authority")
	}
	if retry, err := call("page-one", f.request.selector); err != nil || retry != first || publicReconcileWithdrawalSnapshot(t, f) != firstSnapshot {
		t.Fatal("first page did not replay the same committed effect and cursor", err)
	}
	next := f.request.selector
	next.Cursor = first.NextCursor
	if out, err := call("page-one", next); err == nil || out != (scim.ConnectionReconcileResult{}) {
		t.Fatal("changed selector reused the original request key")
	}
	fault := new(nativeCommitFault)
	uncertain := managedRotationOnPool(t, f.f, f.service, func(config *database.PoolConfig) error {
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			connection, err := fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &managedReconcileWithdrawalCommitFaultConn{connection.(*nativeFaultConn)}, nil
		}
		return nil
	})
	faulted, err := NewManagedConnectionCookieMembershipWithdrawalReconciler(uncertain, f.cookie.keys)
	if err != nil {
		t.Fatal(err)
	}
	secondKey, err := identity.NewIdempotencyKey([]byte("page-two"))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := faulted.ConnectionReconcileCookie(f.f.ctx, f.request.auth, f.cookie.token, secondKey, next); err == nil || out != (scim.ConnectionReconcileResult{}) || !fault.hit.Load() {
		t.Fatal("second-page lost child COMMIT reply looked successful or lost original fault boundary", err)
	}
	unknownSnapshot := continuedWithdrawalSnapshot(t, f)
	second, err := call("page-two", next)
	if err != nil || second.Validate(next, f.service.config.Limits) != nil || second.Examined != 1 || second.Counts != (scim.ConnectionReconcileCounts{Remove: 1}) || second.NextCursor == "" || second.NextCursor == first.NextCursor {
		t.Fatal("next public page did not withdraw only the second exact source", second, err)
	}
	snapshot := continuedWithdrawalSnapshot(t, f)
	if snapshot != unknownSnapshot || continuedWithdrawalProtectedSnapshot(t, f) != protected {
		t.Fatal("second-page recovery repeated effects or overwrote local/different-source authority")
	}
	for range 2 {
		retry, err := call("page-two", next)
		if err != nil || !reflect.DeepEqual(retry, second) || continuedWithdrawalSnapshot(t, f) != snapshot {
			t.Fatal("next-page retry changed original custody or repeated effects", err)
		}
	}
	next.Cursor = second.NextCursor
	if out, err := call("page-three", next); err == nil || out != (scim.ConnectionReconcileResult{}) || continuedWithdrawalSnapshot(t, f) != snapshot {
		t.Fatal("unsupported next User expanded native withdrawal authority")
	}
}

func continuedWithdrawalProtectedSnapshot(t *testing.T, f managedReconcileWithdrawalNativeFixture) string {
	t.Helper()
	var snapshot string
	scope := f.connection.Connection.Scope()
	if err := f.f.pool.Raw().QueryRow(f.f.ctx, `SELECT jsonb_build_object(
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'projections',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,connection_id,resource_id) FROM scim.users p),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.connections c),
 'managed',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.managed_connections c),
 'members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships m WHERE NOT(m.tenant_id=$1 AND m.organization_id=$2 AND m.user_id IN (SELECT user_id FROM scim.users WHERE tenant_id=$1 AND connection_id=$3 AND resource_id IN ($4,$5)))),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,user_id,provider_id,connection_id,resource_id) FROM organization.directory_membership_grants g WHERE NOT(g.tenant_id=$1 AND g.organization_id=$2 AND g.provider_id=$6 AND g.connection_id=$3 AND g.resource_id IN ($4,$5))))::text`,
		string(f.f.tenant), string(f.f.organization), string(scope.ProviderConnectionID), f.resource, f.nextResource, string(scope.ProviderID)).Scan(&snapshot); err != nil {
		t.Fatal("observe protected local and different-source state", err)
	}
	return snapshot
}

func continuedWithdrawalSnapshot(t *testing.T, f managedReconcileWithdrawalNativeFixture) string {
	t.Helper()
	var snapshot string
	var parents, children, effects, retired int
	scope := f.connection.Connection.Scope()
	err := f.f.pool.Raw().QueryRow(f.f.ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose=$2 AND state='committed'),
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose=$3 AND state='committed'),
 (SELECT count(*) FROM organization.command_effects WHERE tenant_id=$1 AND operation=$3),
 (SELECT count(*) FROM organization.directory_membership_grants WHERE tenant_id=$1 AND connection_id=$4 AND resource_id IN ($5,$6) AND NOT active AND version=2),
 jsonb_build_object('commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.commands c WHERE tenant_id=$1 AND purpose IN ($2,$3)),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY user_id,connection_id,resource_id) FROM organization.directory_membership_grants g),
 'members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY user_id) FROM organization.memberships m),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u),
 'projections',(SELECT jsonb_agg(to_jsonb(p) ORDER BY resource_id) FROM scim.users p))::text`,
		string(f.f.tenant), managedReconcileApplyAction, managedReconcileWithdrawalRegistration().Operation.OperationID,
		string(scope.ProviderConnectionID), f.resource, f.nextResource).Scan(&parents, &children, &effects, &retired, &snapshot)
	if err != nil || parents != 2 || children != 2 || effects != 2 || retired != 2 {
		t.Fatal("continuation lacks exactly two real original parents, children and source effects", parents, children, effects, retired, err)
	}
	return snapshot
}
