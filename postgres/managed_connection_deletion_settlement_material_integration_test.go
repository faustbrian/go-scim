//go:build integration

package scimpostgres

import (
	"context"
	"errors"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func newManagedDeletionSettlementMaterialFixture(t *testing.T) *managedDeletionVerifierFixture {
	t.Helper()
	v := newManagedDeletionBulkPreparationFixture(t)
	installSource(t, v.f.ctx, v.f.pool, ConnectionDeletionMappingDispositionMigrationSource{Version: 88})
	installSource(t, v.f.ctx, v.f.pool, ConnectionDeletionExternalIDDispositionMigrationSource{Version: 89})
	policy := configuredPolicy(func(ctx context.Context, decision authorization.DecisionContext) (authorization.Decision, error) {
		request := decision.Request
		allowed := ctx.Err() == nil && decision.Validate() == nil &&
			request.Tenant == authorization.TenantID(v.f.tenant) &&
			request.Subject.ID == authorization.SubjectID(v.f.actor) &&
			request.Resource.ID == authorization.ResourceID(v.scope.Connection.ProviderConnectionID) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.cascade-id", string(v.scope.CascadeID)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.generation", strconv.FormatUint(v.scope.Generation, 10)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.hold-revision", strconv.FormatUint(v.authorizedHoldRevision, 10))
		outcome := authorization.Deny
		switch request.Action {
		case ConnectionDeletionVerifierDispositionPermission, ConnectionDeletionMappingDispositionPermission,
			ConnectionDeletionBulkPreparationDispositionPermission, ConnectionDeletionExternalIDDispositionPermission:
			if allowed {
				outcome = authorization.Allow
			}
		}
		return authorization.Decision{Outcome: outcome, Revision: decision.PolicyRevision}, ctx.Err()
	})
	var err error
	v.service, err = v.base.WithConnectionDeletionVerifierDisposition(policy)
	if err == nil {
		v.service, err = v.service.WithConnectionDeletionMappingDisposition(policy)
	}
	if err == nil {
		v.service, err = v.service.WithConnectionDeletionBulkPreparationDisposition(policy)
	}
	if err == nil {
		v.service, err = v.service.WithConnectionDeletionExternalIDDisposition(policy)
	}
	if err != nil {
		t.Fatal("select the existing native material owners", err)
	}
	return v
}

func assertManagedDeletionSettlementMaterialReady(t *testing.T, v *managedDeletionVerifierFixture, scope ConnectionDeletionBulkScope, revision uint64, want bool) {
	t.Helper()
	reader := func(ctx context.Context, query string, args ...any) (connectionInventoryRows, error) {
		return v.f.pool.Raw().Query(ctx, query, args...)
	}
	got, err := connectionDeletionSettlementMaterialReady(v.f.ctx, reader, scope, revision)
	if err != nil || got != want {
		t.Fatalf("local retained-material readiness = %t, want %t: %v", got, want, err)
	}
}

func finishManagedDeletionSettlementMaterial(t *testing.T, v *managedDeletionVerifierFixture, revision uint64) {
	t.Helper()
	if _, err := v.service.DisposeConnectionDeletionVerifier(v.f.ctx, v.f.admin,
		ConnectionDeletionVerifierDispositionRequest{Scope: v.scope, HoldRevision: revision},
		managedDeletionAuditRequestKey(t, "material-dispose-verifier")); err != nil {
		t.Fatal("native verifier disposition", err)
	}
	if _, err := v.service.DisposeConnectionDeletionMappings(v.f.ctx, v.f.admin,
		ConnectionDeletionMappingDispositionRequest{Scope: v.scope, HoldRevision: revision},
		managedDeletionAuditRequestKey(t, "material-dispose-mappings")); err != nil {
		t.Fatal("native mapping disposition", err)
	}
	preparations, err := v.service.DisposeConnectionDeletionBulkPreparations(v.f.ctx, v.f.admin,
		ConnectionDeletionBulkPreparationDispositionRequest{Scope: v.scope, HoldRevision: revision},
		managedDeletionAuditRequestKey(t, "material-dispose-preparations"))
	if err != nil || !preparations.Exhausted {
		t.Fatal("native empty-inventory preparation checkpoint", err)
	}
	request := ConnectionDeletionExternalIDDispositionRequest{Scope: v.scope, HoldRevision: revision}
	for page := range 2 {
		result, err := v.service.DisposeConnectionDeletionExternalIDs(v.f.ctx, v.f.admin, request,
			managedDeletionAuditRequestKey(t, "material-dispose-external-ids-"+strconv.Itoa(page)))
		if err != nil || result.Exhausted != (page == 1) {
			t.Fatal("native empty User/Group cursor", err)
		}
		request.ExpectedRevision = result.Revision
	}
}

func TestManagedConnectionDeletionSettlementMaterialRequiresNativeCheckpointsAndCurrentClearHold(t *testing.T) {
	v := newManagedDeletionSettlementMaterialFixture(t)
	v.finishPrerequisites(t)
	assertManagedDeletionSettlementMaterialReady(t, v, v.scope, 1, false)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "material-first-clear")
	assertManagedDeletionSettlementMaterialReady(t, v, v.scope, clear.Revision, false)
	if _, err := v.service.DisposeConnectionDeletionVerifier(v.f.ctx, v.f.admin,
		ConnectionDeletionVerifierDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision},
		managedDeletionAuditRequestKey(t, "material-stage-verifier")); err != nil {
		t.Fatal(err)
	}
	assertManagedDeletionSettlementMaterialReady(t, v, v.scope, clear.Revision, false)
	if _, err := v.service.DisposeConnectionDeletionMappings(v.f.ctx, v.f.admin,
		ConnectionDeletionMappingDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision},
		managedDeletionAuditRequestKey(t, "material-stage-mappings")); err != nil {
		t.Fatal(err)
	}
	assertManagedDeletionSettlementMaterialReady(t, v, v.scope, clear.Revision, false)
	preparations, err := v.service.DisposeConnectionDeletionBulkPreparations(v.f.ctx, v.f.admin,
		ConnectionDeletionBulkPreparationDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision},
		managedDeletionAuditRequestKey(t, "material-stage-preparations"))
	if err != nil || !preparations.Exhausted {
		t.Fatal("native operation must actually checkpoint the empty inventory", err)
	}
	assertManagedDeletionSettlementMaterialReady(t, v, v.scope, clear.Revision, false)
	request := ConnectionDeletionExternalIDDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision}
	first, err := v.service.DisposeConnectionDeletionExternalIDs(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "material-stage-users"))
	if err != nil || first.Exhausted {
		t.Fatal("empty User page must retain the Group continuation", err)
	}
	assertManagedDeletionSettlementMaterialReady(t, v, v.scope, clear.Revision, false)
	request.ExpectedRevision = first.Revision
	last, err := v.service.DisposeConnectionDeletionExternalIDs(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "material-stage-groups"))
	if err != nil || !last.Exhausted {
		t.Fatal("native Group page must actually establish terminal continuation", err)
	}
	assertManagedDeletionSettlementMaterialReady(t, v, v.scope, clear.Revision, true)
	held := v.recordHold(t, clear.Revision, ConnectionDeletionHoldHeld, "material-newer-held")
	assertManagedDeletionSettlementMaterialReady(t, v, v.scope, clear.Revision, false)
	assertManagedDeletionSettlementMaterialReady(t, v, v.scope, held.Revision, false)
	later := v.recordHold(t, held.Revision, ConnectionDeletionHoldClear, "material-later-clear")
	assertManagedDeletionSettlementMaterialReady(t, v, v.scope, later.Revision, true)
	assertManagedDeletionSettlementMaterialReady(t, v, v.scope, later.Revision+1, false)
	assertManagedDeletionVerifierPresent(t, v.f, v.scope, false)
	assertManagedDeletionMappingsPresent(t, v, false)
}

func TestManagedConnectionDeletionSettlementMaterialRejectsEveryForeignScopeAndInvalidSelector(t *testing.T) {
	v := newManagedDeletionSettlementMaterialFixture(t)
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "material-scope-clear")
	finishManagedDeletionSettlementMaterial(t, v, clear.Revision)
	for _, change := range []struct {
		name  string
		apply func(*ConnectionDeletionBulkScope)
	}{
		{"tenant", func(s *ConnectionDeletionBulkScope) { s.Connection.TenantID = "AAAAAAAAAAAAAAAAAAAABQ" }},
		{"organization", func(s *ConnectionDeletionBulkScope) { s.Connection.OrganizationID = "AAAAAAAAAAAAAAAAAAAABQ" }},
		{"provider", func(s *ConnectionDeletionBulkScope) { s.Connection.ProviderID = "foreign-provider" }},
		{"connection", func(s *ConnectionDeletionBulkScope) { s.Connection.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAABQ" }},
		{"cascade", func(s *ConnectionDeletionBulkScope) { s.CascadeID = "AAAAAAAAAAAAAAAAAAAABQ" }},
		{"generation", func(s *ConnectionDeletionBulkScope) { s.Generation++ }},
		{"aggregate-version", func(s *ConnectionDeletionBulkScope) { s.AggregateVersion++ }},
		{"trigger-event", func(s *ConnectionDeletionBulkScope) { s.TriggerEventID = strings.Repeat("0", 64) }},
	} {
		t.Run(change.name, func(t *testing.T) {
			scope := v.scope
			change.apply(&scope)
			assertManagedDeletionSettlementMaterialReady(t, v, scope, clear.Revision, false)
		})
	}
	reader := func(context.Context, string, ...any) (connectionInventoryRows, error) {
		t.Fatal("invalid selector reached a database reader")
		return nil, nil
	}
	for _, selector := range []struct {
		scope    ConnectionDeletionBulkScope
		revision uint64
	}{{ConnectionDeletionBulkScope{}, 1}, {v.scope, 0}, {v.scope, math.MaxUint64}} {
		ready, err := connectionDeletionSettlementMaterialReady(v.f.ctx, reader, selector.scope, selector.revision)
		if ready || !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("invalid local material selector accepted", err)
		}
	}
	assertManagedDeletionSettlementMaterialReady(t, v, v.scope, clear.Revision, true)
}

func TestManagedConnectionDeletionSettlementMaterialRejectsInconsistentPhysicalStateAndLatestContinuation(t *testing.T) {
	v := newManagedDeletionSettlementMaterialFixture(t)
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "material-inconsistent-clear")
	finishManagedDeletionSettlementMaterial(t, v, clear.Revision)
	for _, test := range []struct {
		name string
		sql  string
	}{
		{"restored-verifier", `UPDATE scim.connections SET credential_digest=decode(repeat('5a',32),'hex')
 WHERE (tenant_id,organization_id,provider_id,connection_id)=($1,$2,$3,$4)`},
		{"changed-aggregate-version", `UPDATE scim.connections SET version=version+1
 WHERE (tenant_id,organization_id,provider_id,connection_id)=($1,$2,$3,$4)`},
		{"changed-original-command", `UPDATE scim.connections SET command_id='AAAAAAAAAAAAAAAAAAAABQ'
 WHERE (tenant_id,organization_id,provider_id,connection_id)=($1,$2,$3,$4)`},
		{"restored-mappings", `ALTER TABLE scim.managed_connections DISABLE TRIGGER scim_managed_connection_mappings_disposition_guard;
 UPDATE scim.managed_connections m SET mappings=convert_to('{}','UTF8') FROM scim.connection_delete_cascades d
 WHERE d.cascade_id=$1 AND d.generation=$2::numeric AND (m.tenant_id,m.organization_id,m.provider_id,m.connection_id)
 =(d.tenant_id,d.organization_id,d.provider_id,d.connection_id)`},
		{"missing-verifier-checkpoint", `ALTER TABLE scim.connection_delete_verifier_dispositions DISABLE TRIGGER scim_connection_delete_verifier_dispositions_guard;
 DELETE FROM scim.connection_delete_verifier_dispositions WHERE cascade_id=$1 AND generation=$2::numeric`},
		{"missing-mapping-checkpoint", `ALTER TABLE scim.connection_delete_mapping_dispositions DISABLE TRIGGER scim_connection_delete_mapping_dispositions_guard;
 DELETE FROM scim.connection_delete_mapping_dispositions WHERE cascade_id=$1 AND generation=$2::numeric`},
		{"newer-preparation-continuation", `INSERT INTO scim.connection_delete_bulk_preparation_progress
 (cascade_id,generation,revision,command_id,hold_revision,parent_id,disposed,exhausted,processed_at)
 SELECT $1,$2::numeric,revision+1,'AAAAAAAAAAAAAAAAAAAABQ',hold_revision,'AAAAAAAAAAAAAAAAAAAACQ',0,false,processed_at
 FROM scim.connection_delete_bulk_preparation_progress WHERE cascade_id=$1 AND generation=$2::numeric ORDER BY revision DESC LIMIT 1`},
		{"newer-external-id-continuation", `INSERT INTO scim.connection_delete_external_id_progress
 (cascade_id,generation,revision,command_id,hold_revision,next_phase,after_resource_id,processed,changed,processed_at)
 SELECT $1,$2::numeric,revision+1,'AAAAAAAAAAAAAAAAAAAABQ',hold_revision,1,'AAAAAAAAAAAAAAAAAAAACQ',16,0,processed_at
 FROM scim.connection_delete_external_id_progress WHERE cascade_id=$1 AND generation=$2::numeric ORDER BY revision DESC LIMIT 1`},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx, err := v.f.pool.Raw().Begin(v.f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := tx.Rollback(v.f.ctx); err != nil {
					t.Error("rollback storage-only inconsistency fixture", err)
				}
			}()
			// These deliberate storage inconsistencies are rollback-only predicate
			// fixtures, not native commands or evidence of complete settlement.
			args := v.scope.args()
			if strings.Contains(test.sql, "ALTER TABLE") {
				statements := strings.Split(test.sql, ";")
				if _, err := tx.Exec(v.f.ctx, statements[0]); err != nil {
					t.Fatal(err)
				}
				if _, err := tx.Exec(v.f.ctx, statements[1], args[4:6]...); err != nil {
					t.Fatal(err)
				}
			} else {
				selected := args[4:6]
				if strings.HasPrefix(test.sql, "UPDATE") {
					selected = args[:4]
				}
				if _, err := tx.Exec(v.f.ctx, test.sql, selected...); err != nil {
					t.Fatal(err)
				}
			}
			reader := func(ctx context.Context, query string, args ...any) (connectionInventoryRows, error) {
				return tx.Query(ctx, query, args...)
			}
			if ready, err := connectionDeletionSettlementMaterialReady(v.f.ctx, reader, v.scope, clear.Revision); err != nil || ready {
				t.Fatal("inconsistent physical state or superseding nonterminal cursor accepted", err)
			}
		})
	}
	assertManagedDeletionSettlementMaterialReady(t, v, v.scope, clear.Revision, true)
}

func TestManagedConnectionDeletionSettlementMaterialUsesImmutableNativeCheckpoints(t *testing.T) {
	v := newManagedDeletionSettlementMaterialFixture(t)
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "material-immutable-clear")
	finishManagedDeletionSettlementMaterial(t, v, clear.Revision)
	for _, retained := range []struct{ table, constraint string }{
		{"connection_delete_verifier_dispositions", "scim_connection_delete_verifier_dispositions_guard"},
		{"connection_delete_mapping_dispositions", "scim_connection_delete_mapping_dispositions_guard"},
		{"connection_delete_bulk_preparation_progress", "scim_bulk_preparation_progress_immutable"},
		{"connection_delete_external_id_progress", "scim_external_id_progress_immutable"},
	} {
		t.Run(retained.table, func(t *testing.T) {
			_, err := v.f.pool.Raw().Exec(v.f.ctx, "UPDATE scim."+pgx.Identifier{retained.table}.Sanitize()+" SET hold_revision=hold_revision WHERE cascade_id=$1 AND generation=$2::numeric",
				string(v.scope.CascadeID), strconv.FormatUint(v.scope.Generation, 10))
			var rejected *pgconn.PgError
			if !errors.As(err, &rejected) || rejected.Code != "23514" || rejected.ConstraintName != retained.constraint {
				t.Fatal("native retained checkpoint lost its exact immutability guard", err)
			}
		})
	}
	assertManagedDeletionSettlementMaterialReady(t, v, v.scope, clear.Revision, true)
}

// Only the target's initial checkpoints use native commands. The added history
// is storage-only plan metadata, not signed acknowledgements for those scopes,
// admitted retention decisions, or evidence that any connection was settled.
func TestManagedConnectionDeletionSettlementMaterialRepresentativePlans(t *testing.T) {
	v := newManagedDeletionSettlementMaterialFixture(t)
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "material-plan-clear")
	finishManagedDeletionSettlementMaterial(t, v, clear.Revision)
	acquired, err := v.f.pool.Raw().Acquire(v.f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(v.f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	seedManagedDeletionBulkPlanAdmissions(t, v.f, connection, v.scope)
	seedManagedDeletionSettlementMaterialPlanRows(t, v, connection)
	prepareManagedPointQuery(t, v.f.nativeFixture, connection, "settlement-material", connectionDeletionSettlementMaterialReadySQL,
		[]uint32{25, 25, 25, 25, 25, 1700, 1700, 25, 20})
	var engine string
	if err := connection.QueryRow(v.f.ctx, `SHOW server_version`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s; 2,000 unrelated synthetic exact admissions and material checkpoints; target hold/preparation/external-ID histories have 512 revisions; fresh statistics; normal planner, warm serial samples", engine)
	for _, selected := range []struct {
		name     string
		scope    ConnectionDeletionBulkScope
		revision int64
		want     bool
	}{
		{"dense-latest", v.scope, 512, true},
		{"superseded-hold", v.scope, 1, false},
		{"missing-exact-admission", func() ConnectionDeletionBulkScope {
			scope := v.scope
			scope.Connection.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAABQ"
			return scope
		}(), 512, false},
		{"wrong-tenant-with-real-cascade", func() ConnectionDeletionBulkScope {
			scope := v.scope
			scope.Connection.TenantID = "AAAAAAAAAAAAAAAAAAAABQ"
			return scope
		}(), 512, false},
	} {
		t.Run(selected.name, func(t *testing.T) {
			measureManagedPointQuery(t, v.f.nativeFixture, connection, "retained-material/"+selected.name,
				connectionDeletionSettlementMaterialReadySQL, append(selected.scope.args(), selected.revision), 1, 1,
				[]string{"connection_delete_cascades", "connections", "managed_connections", "connection_delete_hold_decisions",
					"connection_delete_verifier_dispositions", "connection_delete_mapping_dispositions",
					"connection_delete_bulk_preparation_progress", "connection_delete_external_id_progress"},
				func(row []any) bool { return len(row) == 1 && row[0] == selected.want })
		})
	}
	t.Log("one incremental read per sample; no payload projection, full inventory scan, writer, or second authority; includes transfer but excludes pool acquisition/outer Work; synthetic metadata is not complete settlement, production, cold-I/O, or concurrent-writer proof")
}

func seedManagedDeletionSettlementMaterialPlanRows(t *testing.T, v *managedDeletionVerifierFixture, connection *pgx.Conn) {
	t.Helper()
	args := []any{string(v.scope.CascadeID), strconv.FormatUint(v.scope.Generation, 10)}
	for _, consumer := range []string{"audit", "sso"} {
		if _, err := connection.Exec(v.f.ctx, `INSERT INTO scim.connection_delete_`+consumer+`_acknowledgements
 (cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at)
 SELECT d.cascade_id,d.generation,translate(rtrim(encode(decode(md5('material-plan-`+consumer+`-'||d.cascade_id),'hex'),'base64'),'='),'+/','-_'),
 a.acknowledgement,a.key_version,a.occurred_at
 FROM scim.connection_delete_cascades d CROSS JOIN scim.connection_delete_`+consumer+`_acknowledgements a
 WHERE d.cascade_id<>$1 AND a.cascade_id=$1 AND a.generation=$2::numeric`, args...); err != nil {
			t.Fatal("seed storage-only predecessor plan metadata", err)
		}
	}
	if _, err := connection.Exec(v.f.ctx, `INSERT INTO scim.connection_delete_bulk_progress
 (cascade_id,generation,revision,after_parent_id,blocked_parent_id,exhausted,command_id)
 SELECT cascade_id,generation,1,'','',true,translate(rtrim(encode(decode(md5('material-plan-bulk-'||cascade_id),'hex'),'base64'),'='),'+/','-_')
 FROM scim.connection_delete_cascades WHERE cascade_id<>$1`, args[:1]...); err != nil {
		t.Fatal("seed storage-only Bulk plan metadata", err)
	}
	if _, err := connection.Exec(v.f.ctx, `INSERT INTO scim.connection_delete_organization_acknowledgements
 (cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at,bulk_revision)
 SELECT d.cascade_id,d.generation,translate(rtrim(encode(decode(md5('material-plan-org-'||d.cascade_id),'hex'),'base64'),'='),'+/','-_'),
 a.acknowledgement,a.key_version,a.occurred_at,1
 FROM scim.connection_delete_cascades d CROSS JOIN scim.connection_delete_organization_acknowledgements a
 WHERE d.cascade_id<>$1 AND a.cascade_id=$1 AND a.generation=$2::numeric`, args...); err != nil {
		t.Fatal("seed storage-only organization plan metadata", err)
	}
	if _, err := connection.Exec(v.f.ctx, `INSERT INTO scim.connection_delete_hold_decisions
 (cascade_id,generation,revision,command_id,state,authority_digest,reason_code,recorded_at)
 SELECT d.cascade_id,d.generation,n,translate(rtrim(encode(decode(md5('material-plan-hold-'||d.cascade_id||'-'||n),'hex'),'base64'),'='),'+/','-_'),
 'clear',sha256('synthetic material plan'),'plan-fixture',statement_timestamp()
 FROM scim.connection_delete_cascades d CROSS JOIN LATERAL
 generate_series(CASE WHEN d.cascade_id=$1 THEN 2 ELSE 1 END,CASE WHEN d.cascade_id=$1 THEN 512 ELSE 1 END) n`, args[:1]...); err != nil {
		t.Fatal("seed dense target and unrelated hold histories", err)
	}
	for _, material := range []string{"verifier", "mapping"} {
		if _, err := connection.Exec(v.f.ctx, `INSERT INTO scim.connection_delete_`+material+`_dispositions
 (cascade_id,generation,hold_revision,command_id,disposed_at)
 SELECT cascade_id,generation,1,translate(rtrim(encode(decode(md5('material-plan-`+material+`-'||cascade_id),'hex'),'base64'),'='),'+/','-_'),statement_timestamp()
 FROM scim.connection_delete_cascades WHERE cascade_id<>$1`, args[:1]...); err != nil {
			t.Fatal("seed unrelated immutable material plan checkpoints", err)
		}
	}
	if _, err := connection.Exec(v.f.ctx, `INSERT INTO scim.managed_connections
 (tenant_id,organization_id,provider_id,connection_id,mappings,deprovision_policy)
 SELECT tenant_id,organization_id,provider_id,connection_id,convert_to('{}','UTF8'),'remove-membership'
 FROM scim.connection_delete_cascades WHERE cascade_id<>$1`, args[:1]...); err != nil {
		t.Fatal("populate unrelated managed-connection plan rows", err)
	}
	if _, err := connection.Exec(v.f.ctx, `UPDATE scim.managed_connections m SET mappings=NULL FROM scim.connection_delete_cascades d
 WHERE d.cascade_id<>$1 AND (m.tenant_id,m.organization_id,m.provider_id,m.connection_id)
 =(d.tenant_id,d.organization_id,d.provider_id,d.connection_id)`, args[:1]...); err != nil {
		t.Fatal("populate physical mappings using the installed exact-disposition guard", err)
	}
	if _, err := connection.Exec(v.f.ctx, `INSERT INTO scim.connection_delete_bulk_preparation_progress
 (cascade_id,generation,revision,command_id,hold_revision,parent_id,disposed,exhausted,processed_at)
 SELECT d.cascade_id,d.generation,n,translate(rtrim(encode(decode(md5('material-plan-preparation-'||d.cascade_id||'-'||n),'hex'),'base64'),'='),'+/','-_'),
 n,'',0,true,statement_timestamp()
 FROM scim.connection_delete_cascades d CROSS JOIN LATERAL
 generate_series(CASE WHEN d.cascade_id=$1 THEN 2 ELSE 1 END,CASE WHEN d.cascade_id=$1 THEN 512 ELSE 1 END) n`, args[:1]...); err != nil {
		t.Fatal("seed dense target and unrelated preparation plan histories", err)
	}
	if _, err := connection.Exec(v.f.ctx, `INSERT INTO scim.connection_delete_external_id_progress
 (cascade_id,generation,revision,command_id,hold_revision,next_phase,after_resource_id,processed,changed,processed_at)
 SELECT d.cascade_id,d.generation,n,translate(rtrim(encode(decode(md5('material-plan-external-'||d.cascade_id||'-'||n),'hex'),'base64'),'='),'+/','-_'),
 n,2,'',0,0,statement_timestamp()
 FROM scim.connection_delete_cascades d CROSS JOIN LATERAL
 generate_series(CASE WHEN d.cascade_id=$1 THEN 3 ELSE 1 END,CASE WHEN d.cascade_id=$1 THEN 512 ELSE 1 END) n`, args[:1]...); err != nil {
		t.Fatal("seed dense target and unrelated cursor plan histories", err)
	}
	for _, table := range []string{"connections", "managed_connections", "connection_delete_cascades", "connection_delete_hold_decisions",
		"connection_delete_verifier_dispositions", "connection_delete_mapping_dispositions",
		"connection_delete_bulk_preparation_progress", "connection_delete_external_id_progress"} {
		if _, err := connection.Exec(v.f.ctx, "ANALYZE scim."+pgx.Identifier{table}.Sanitize()); err != nil {
			t.Fatal("collect representative retained-material statistics", err)
		}
	}
	var holds, preparations, externalIDs int
	if err := connection.QueryRow(v.f.ctx, `SELECT
 (SELECT count(*) FROM scim.connection_delete_hold_decisions),
 (SELECT count(*) FROM scim.connection_delete_bulk_preparation_progress),
 (SELECT count(*) FROM scim.connection_delete_external_id_progress)`).Scan(&holds, &preparations, &externalIDs); err != nil || holds != 2512 || preparations != 2512 || externalIDs != 2512 {
		t.Fatal("representative material history lost dense or unrelated rows", holds, preparations, externalIDs, err)
	}
}
