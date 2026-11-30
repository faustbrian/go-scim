//go:build integration

package scimpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
)

func deletionUnstartedBulkChildFixture(t *testing.T) (*managedConnectionAdminFixture, *ManagedConnectionService, ConnectionDeletionUnstartedBulkChildScope) {
	t.Helper()
	f, service, progress := deletionBulkProgressFixture(t)
	scope := ConnectionDeletionUnstartedBulkChildScope{Inventory: progress.Inventory, ParentID: managedDeletionBulkCommand(1)}
	seedManagedDeletionBulkParent(t, f, scope.Inventory.Connection, scope.ParentID, []string{"admitted"})
	installSource(t, f.ctx, f.pool, ConnectionDeletionBulkChildSettlementMigrationSource{Version: 64})
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT command_id FROM scim.bulk_children WHERE parent_id=$1 AND ordinal=0`, string(scope.ParentID)).Scan(&scope.ChildID); err != nil {
		t.Fatal("read the original unclaimed retained child", err)
	}
	return f, service, scope
}

func TestManagedConnectionDeletionUnstartedBulkChildSettlesOnceAndReleasesProgress(t *testing.T) {
	f, service, scope := deletionUnstartedBulkChildFixture(t)
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipMigrationSource{Version: 52})
	if _, err := f.pool.Raw().Exec(f.ctx, groupsProjectionSQL); err != nil {
		t.Fatal("install optional Group projection for retention check", err)
	}
	sibling, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "unstarted-bulk-unrelated", "unstarted-bulk-unrelated-create"))
	if err != nil {
		t.Fatal("create an unrelated live connection", err)
	}
	user, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserCreate,
		Credential: sibling.Bearer, IdempotencyKey: "unstarted-bulk-unrelated-person", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"unstarted-bulk-unrelated-person"}`)})
	if err != nil || user.Status != 201 {
		t.Fatal("provision an unrelated real User", err)
	}
	resourceID := parseNativeUser(t, user).ID
	var userID string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT user_id FROM scim.users WHERE tenant_id=$1 AND resource_id=$2`, string(f.tenant), resourceID).Scan(&userID); err != nil {
		t.Fatal("read unrelated native User identity", err)
	}
	seedManagedWithdrawalMember(t, f, userID)
	siblingScope := sibling.Connection.Scope()
	seedManagedWithdrawalGrant(t, f, userID, string(siblingScope.ProviderID), string(siblingScope.ProviderConnectionID), resourceID)
	preserved := func() string {
		t.Helper()
		var state string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'identities',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY to_jsonb(u)::text) FROM scim.users u),
 'groups',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM scim.groups g),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.memberships m),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM organization.directory_membership_grants g),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text) FROM scim.connections c),
 'managed',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM scim.managed_connections m),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation) FROM scim.connection_delete_cascades c)
 )::text`).Scan(&state); err != nil {
			t.Fatal("snapshot retained users, grants and nonterminal deletion state", err)
		}
		return state
	}
	before := preserved()
	progressScope := ConnectionDeletionBulkProgressScope{Inventory: scope.Inventory}
	blocked, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, progressScope, deletionBulkWorkerKey(t, "unstarted-bulk-blocked-progress"))
	if err != nil || blocked.Revision != 1 || blocked.BlockedOn != scope.ParentID || blocked.After != "" || blocked.Exhausted {
		t.Fatal("the original admitted child did not block native progress", blocked, err)
	}
	key := deletionBulkWorkerKey(t, "unstarted-bulk-settle-original")
	settled, err := service.SettleConnectionDeletionUnstartedBulkChild(f.ctx, f.admin, scope, key)
	if err != nil || settled.ChildID != scope.ChildID || settled.CommandID == "" || settled.CommandID == scope.ChildID || settled.CommandID == scope.ParentID {
		t.Fatal("fresh administrator did not settle the exact original child with a distinct native command", settled, err)
	}
	var terminal, marker bool
	var failures, originalClaims, originalCommands, commands, audits, events int
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT
 b.status='failed' AND b.result_code=503 AND b.skip_reason='none' AND b.result_resource_id IS NULL AND b.result_version IS NULL,
 b.deletion_settlement_command_id=$3,p.failed_count,
 (SELECT count(*) FROM identity.identity_command_id_claims WHERE command_id=decode(translate(b.command_id,'-_','+/')||'==','base64')),
 (SELECT count(*) FROM identity.commands WHERE command_id=decode(translate(b.command_id,'-_','+/')||'==','base64')),
 (SELECT count(*) FROM identity.commands WHERE command_id=decode(translate($3,'-_','+/')||'==','base64') AND state='committed'),
 (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=decode(translate($3,'-_','+/')||'==','base64')),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=decode(translate($3,'-_','+/')||'==','base64'))
 FROM scim.bulk_children b JOIN scim.bulk_requests p USING(parent_id)
 WHERE b.parent_id=$1 AND b.command_id=$2 AND b.ordinal=0`, string(scope.ParentID), string(scope.ChildID), string(settled.CommandID)).Scan(
		&terminal, &marker, &failures, &originalClaims, &originalCommands, &commands, &audits, &events)
	if err != nil || !terminal || !marker || failures != 1 || originalClaims != 0 || originalCommands != 0 || commands != 1 || audits != 1 || events != 1 {
		t.Fatal("failed 503, owner marker, count, native command, audit and event did not commit together without claiming the original child", terminal, marker, failures, originalClaims, originalCommands, commands, audits, events, err)
	}
	installSource(t, f.ctx, f.pool, ConnectionDeletionBulkChildSettlementValidationMigrationSource{Version: 65})
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.bulk_children SET deletion_settlement_command_id=NULL WHERE parent_id=$1 AND ordinal=0`, string(scope.ParentID)); err == nil {
		t.Fatal("the original settlement marker was mutable")
	}
	progressScope.ExpectedRevision = blocked.Revision
	exhausted, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, progressScope, deletionBulkWorkerKey(t, "unstarted-bulk-exhausted-progress"))
	if err != nil || exhausted.Revision != 2 || exhausted.After != scope.ParentID || exhausted.BlockedOn != "" || !exhausted.Exhausted {
		t.Fatal("the real child settlement did not release the single retained parent", exhausted, err)
	}
	history := snapshotManagedDeletionBulkState(t, f)
	for range 2 {
		if replay, err := service.SettleConnectionDeletionUnstartedBulkChild(f.ctx, f.admin, scope, key); err != nil || replay != settled {
			t.Fatal("same key did not recover the exact native settlement", replay, err)
		}
	}
	changed := scope
	changed.ChildID = managedDeletionBulkCommand(7)
	if result, err := service.SettleConnectionDeletionUnstartedBulkChild(f.ctx, f.admin, changed, key); err == nil || result != (ConnectionDeletionUnstartedBulkChildSettlement{}) {
		t.Fatal("the original key accepted a changed child", result, err)
	}
	if snapshotManagedDeletionBulkState(t, f) != history || preserved() != before {
		t.Fatal("replay counted twice, changed unrelated users/grants, acknowledged a consumer or terminalized the deletion")
	}
}

func TestManagedConnectionDeletionUnstartedBulkChildRequiresCurrentAuthorityAndExactScope(t *testing.T) {
	f, service, scope := deletionUnstartedBulkChildFixture(t)
	before := deletionBulkProgressRetainedState(t, f)
	for _, test := range []struct {
		name   string
		change func(*ConnectionDeletionUnstartedBulkChildScope)
	}{
		{"tenant", func(s *ConnectionDeletionUnstartedBulkChildScope) {
			s.Inventory.Connection.TenantID = "AAAAAAAAAAAAAAAAAAAAAQ"
		}},
		{"organization", func(s *ConnectionDeletionUnstartedBulkChildScope) {
			s.Inventory.Connection.OrganizationID = "AAAAAAAAAAAAAAAAAAAAAg"
		}},
		{"provider", func(s *ConnectionDeletionUnstartedBulkChildScope) {
			s.Inventory.Connection.ProviderID = "unstarted-other-provider"
		}},
		{"connection", func(s *ConnectionDeletionUnstartedBulkChildScope) {
			s.Inventory.Connection.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAAAw"
		}},
		{"cascade", func(s *ConnectionDeletionUnstartedBulkChildScope) { s.Inventory.CascadeID = "AAAAAAAAAAAAAAAAAAAABA" }},
		{"generation", func(s *ConnectionDeletionUnstartedBulkChildScope) { s.Inventory.Generation++ }},
		{"aggregate version", func(s *ConnectionDeletionUnstartedBulkChildScope) { s.Inventory.AggregateVersion++ }},
		{"trigger event", func(s *ConnectionDeletionUnstartedBulkChildScope) {
			s.Inventory.TriggerEventID = strings.Repeat("a", 64)
		}},
		{"parent", func(s *ConnectionDeletionUnstartedBulkChildScope) { s.ParentID = managedDeletionBulkCommand(8) }},
		{"ordinal", func(s *ConnectionDeletionUnstartedBulkChildScope) { s.Ordinal = 1 }},
		{"child", func(s *ConnectionDeletionUnstartedBulkChildScope) { s.ChildID = managedDeletionBulkCommand(9) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := scope
			test.change(&changed)
			result, err := service.SettleConnectionDeletionUnstartedBulkChild(f.ctx, f.admin, changed, deletionBulkWorkerKey(t, "unstarted-bulk-wrong-"+strings.ReplaceAll(test.name, " ", "-")))
			if err == nil || result != (ConnectionDeletionUnstartedBulkChildSettlement{}) || deletionBulkProgressRetainedState(t, f) != before {
				t.Fatal("mismatched scope changed the retained child or pending deletion", result, err)
			}
		})
	}
	if result, err := service.SettleConnectionDeletionUnstartedBulkChild(f.ctx, organization.Authentication{TenantID: f.tenant}, scope, deletionBulkWorkerKey(t, "unstarted-bulk-anonymous")); err == nil || result != (ConnectionDeletionUnstartedBulkChildSettlement{}) {
		t.Fatal("an unauthenticated caller settled the child", result, err)
	}
	policy := service.config.Authorization
	withoutWrite := *service
	denials := 0
	withoutWrite.config.Authorization = configuredPolicy(func(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
		if d.Request.Action == "org:scim-write" {
			denials++
			return authorization.Decision{Outcome: authorization.Deny, Revision: d.PolicyRevision}, nil
		}
		return policy.Decide(ctx, d)
	})
	key := deletionBulkWorkerKey(t, "unstarted-bulk-current-write")
	if result, err := withoutWrite.SettleConnectionDeletionUnstartedBulkChild(f.ctx, f.admin, scope, key); !errors.As(err, new(identity.ForbiddenError)) || denials == 0 || result != (ConnectionDeletionUnstartedBulkChildSettlement{}) || deletionBulkProgressRetainedState(t, f) != before {
		t.Fatal("settlement bypassed exact current org:scim-write", result, err)
	}
	settled, err := service.SettleConnectionDeletionUnstartedBulkChild(f.ctx, f.admin, scope, key)
	if err != nil || settled.ChildID != scope.ChildID || settled.CommandID == "" {
		t.Fatal("ordinary authorization denial consumed the administrator's key", settled, err)
	}
	before = snapshotManagedDeletionBulkState(t, f)
	denials = 0
	if result, err := withoutWrite.SettleConnectionDeletionUnstartedBulkChild(f.ctx, f.admin, scope, key); !errors.As(err, new(identity.ForbiddenError)) || denials == 0 || result != (ConnectionDeletionUnstartedBulkChildSettlement{}) || snapshotManagedDeletionBulkState(t, f) != before {
		t.Fatal("successful key replay bypassed current administrator authority", result, err)
	}
}

func TestManagedConnectionDeletionUnstartedBulkChildLeavesPermanentOriginalClaimsPending(t *testing.T) {
	for _, retired := range []bool{false, true} {
		t.Run(map[bool]string{false: "claimed", true: "retired claim"}[retired], func(t *testing.T) {
			f, service, scope := deletionUnstartedBulkChildFixture(t)
			raw, err := base64.RawURLEncoding.DecodeString(string(scope.ChildID))
			if err != nil {
				t.Fatal(err)
			}
			if retired {
				_, err = f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,retired) VALUES($1,true)`, raw)
			} else {
				_, err = f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'foreign-tenant','identity.foreign.operation',$2,1,$3)`, raw, make([]byte, 32), []byte{1})
			}
			if err != nil {
				t.Fatal("install a permanent original claim without a journal", err)
			}
			before := deletionBulkProgressRetainedState(t, f)
			result, err := service.SettleConnectionDeletionUnstartedBulkChild(f.ctx, f.admin, scope, deletionBulkWorkerKey(t, "unstarted-bulk-permanent-claim"))
			if !errors.As(err, new(identity.ConflictError)) || result != (ConnectionDeletionUnstartedBulkChildSettlement{}) || deletionBulkProgressRetainedState(t, f) != before {
				t.Fatal("an existing permanent original claim was settled or disclosed", result, err)
			}
			var claims, journals int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity.identity_command_id_claims WHERE command_id=$1),(SELECT count(*) FROM identity.commands WHERE command_id=$1)`, raw).Scan(&claims, &journals); err != nil || claims != 1 || journals != 0 {
				t.Fatal("claim conflict replaced the permanent claim or fabricated an original journal", claims, journals, err)
			}
			progress, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, ConnectionDeletionBulkProgressScope{Inventory: scope.Inventory}, deletionBulkWorkerKey(t, "unstarted-bulk-claimed-progress"))
			if err != nil || progress.BlockedOn != scope.ParentID || progress.Exhausted || deletionBulkProgressRetainedState(t, f) != before {
				t.Fatal("the unresolved claimed child no longer blocks progress", progress, err)
			}
		})
	}
}
