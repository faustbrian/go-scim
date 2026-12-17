//go:build integration

package scimpostgres

import (
	"context"
	"fmt"
	"net"
	"reflect"
	"testing"

	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
)

// Every operation enters through the production public Go method. The fixture
// seeds only the original stale contribution; no success or effect is seeded.
func TestManagedConnectionCookieMembershipWithdrawalPublicOriginalReplay(t *testing.T) {
	for _, deleted := range []bool{false, true} {
		for _, otherSource := range []bool{false, true} {
			t.Run(fmt.Sprintf("deleted=%t/other-source=%t", deleted, otherSource), func(t *testing.T) {
				fixture := newManagedReconcileWithdrawalNativeFixture(t, deleted, otherSource)
				ordinary, err := NewManagedConnectionCookieReconciler(fixture.service, fixture.cookie.keys)
				if err != nil {
					t.Fatal(err)
				}
				call := func(reconciler *ManagedConnectionCookieReconciler, selector scim.ConnectionReconcileRequest) (scim.ConnectionReconcileResult, error) {
					return reconciler.ConnectionReconcileCookie(fixture.f.ctx, fixture.request.auth, fixture.cookie.token, fixture.request.key, selector)
				}
				if result, err := call(ordinary, fixture.request.selector); err == nil || result != (scim.ConnectionReconcileResult{}) {
					t.Fatal("ordinary dry-run constructor enabled Apply")
				}
				reconciler, err := NewManagedConnectionCookieMembershipWithdrawalReconciler(fixture.service, fixture.cookie.keys)
				if err != nil {
					t.Fatal(err)
				}
				var unknownSnapshot string
				if !deleted && otherSource {
					fault := new(nativeCommitFault)
					uncertain := managedRotationOnPool(t, fixture.f, fixture.service, func(config *database.PoolConfig) error {
						config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
							connection, err := fault.dial(ctx, network, address)
							if err != nil {
								return nil, err
							}
							return &managedReconcileWithdrawalCommitFaultConn{connection.(*nativeFaultConn)}, nil
						}
						return nil
					})
					faulted, err := NewManagedConnectionCookieMembershipWithdrawalReconciler(uncertain, fixture.cookie.keys)
					if err != nil {
						t.Fatal(err)
					}
					if result, err := call(faulted, fixture.request.selector); err == nil || result != (scim.ConnectionReconcileResult{}) || !fault.hit.Load() {
						t.Fatal("public lost actual child COMMIT reply looked successful", result, err)
					}
					unknownSnapshot = publicReconcileWithdrawalSnapshot(t, fixture)
				}
				first, err := call(reconciler, fixture.request.selector)
				if err != nil || first.Validate(fixture.request.selector, fixture.service.config.Limits) != nil ||
					first.Scope != fixture.connection.Connection.Scope() || first.Mode != scim.ConnectionReconcileApply ||
					first.ConnectionVersion != fixture.request.selector.ExpectedVersion || first.Examined != 1 ||
					first.Counts != (scim.ConnectionReconcileCounts{Remove: 1}) || first.NextCursor != "" || first.ReconciliationCursor != "" {
					t.Fatal("public Apply did not acknowledge only the real committed withdrawal", first, err)
				}
				snapshot := publicReconcileWithdrawalSnapshot(t, fixture)
				if unknownSnapshot != "" && snapshot != unknownSnapshot {
					t.Fatal("public recovery repeated the child committed before its lost reply")
				}
				for range 2 {
					retry, err := call(reconciler, fixture.request.selector)
					if err != nil || !reflect.DeepEqual(retry, first) || publicReconcileWithdrawalSnapshot(t, fixture) != snapshot {
						t.Fatal("public same-key retry changed its result, native commands or exact effect", err)
					}
				}
				for _, change := range []func(*scim.ConnectionReconcileRequest){
					func(r *scim.ConnectionReconcileRequest) { r.Limit = 2 },
					func(r *scim.ConnectionReconcileRequest) { r.Cursor = "unsupported-continuation" },
					func(r *scim.ConnectionReconcileRequest) { r.Mode = scim.ConnectionReconcileDryRun },
				} {
					selector := fixture.request.selector
					change(&selector)
					if result, err := call(reconciler, selector); err == nil || result != (scim.ConnectionReconcileResult{}) || publicReconcileWithdrawalSnapshot(t, fixture) != snapshot {
						t.Fatal("unsupported selector reported success or changed original custody")
					}
				}
				if fixture.protectedSnapshot(t) != fixture.protected {
					t.Fatal("public withdrawal changed identities, projections, local or sibling authority")
				}
				// Controlled drift is not a child effect or success record. An
				// unrelated owner advance must not become the original child's
				// authenticated successor when the public key is retried.
				changed, err := fixture.f.pool.Raw().Exec(fixture.f.ctx,
					`UPDATE organization.organizations SET version=version+1 WHERE tenant_id=$1 AND organization_id=$2`,
					string(fixture.f.tenant), string(fixture.f.organization))
				if err != nil || changed.RowsAffected() != 1 {
					t.Fatal("establish unrelated owner-version drift", err)
				}
				if result, err := call(reconciler, fixture.request.selector); err == nil || result != (scim.ConnectionReconcileResult{}) || publicReconcileWithdrawalSnapshot(t, fixture) != snapshot {
					t.Fatal("public retry adopted unrelated newer organization authority or changed committed effects", result, err)
				}
			})
		}
	}
}

func publicReconcileWithdrawalSnapshot(t *testing.T, fixture managedReconcileWithdrawalNativeFixture) string {
	t.Helper()
	var parentCount, childCount, effectCount int
	var active, memberActive bool
	var contribution, snapshot string
	if err := fixture.f.pool.Raw().QueryRow(fixture.f.ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose=$2 AND state='committed'),
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose=$3 AND state='committed'),
 (SELECT count(*) FROM organization.command_effects WHERE tenant_id=$1 AND operation=$3),
 g.active,g.version::text,m.state='active',
 jsonb_build_object('parents',(SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.commands c WHERE tenant_id=$1 AND purpose=$2),
 'children',(SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.commands c WHERE tenant_id=$1 AND purpose=$3),
 'effects',(SELECT jsonb_agg(to_jsonb(e) ORDER BY command_id) FROM organization.command_effects e WHERE tenant_id=$1 AND operation=$3),
 'grant',to_jsonb(g),'member',to_jsonb(m))::text
 FROM organization.directory_membership_grants g JOIN organization.memberships m USING(tenant_id,organization_id,user_id)
 WHERE g.tenant_id=$1 AND g.organization_id=$4 AND g.user_id=$5 AND g.provider_id=$6 AND g.connection_id=$7 AND g.resource_id=$8`,
		string(fixture.f.tenant), managedReconcileApplyAction, managedReconcileWithdrawalRegistration().Operation.OperationID,
		string(fixture.f.organization), fixture.user, string(fixture.connection.Connection.Scope().ProviderID),
		string(fixture.connection.Connection.Scope().ProviderConnectionID), fixture.resource,
	).Scan(&parentCount, &childCount, &effectCount, &active, &contribution, &memberActive, &snapshot); err != nil ||
		parentCount != 1 || childCount != 1 || effectCount != 1 || active || contribution != "2" || memberActive != fixture.otherSource {
		t.Fatal("public result lacks exactly one real parent, child and contribution effect", parentCount, childCount, effectCount, err)
	}
	return snapshot
}
