//go:build integration

package scimpostgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

func selectManagedDeletionObservationSource(t *testing.T, service *ManagedConnectionService, scope scim.ConnectionScope) *ManagedDirectoryStartSource {
	t.Helper()
	source, err := service.SelectDirectoryStartSource(scim.Scope{TenantID: scope.TenantID, OrganizationID: scope.OrganizationID,
		ProviderID: string(scope.ProviderID), ConnectionID: string(scope.ProviderConnectionID)})
	if err != nil {
		t.Fatal("select the exact trusted source without a provisioning bearer", err)
	}
	return source
}

func TestManagedDirectoryObservePendingDeletionRequiresExactAdmission(t *testing.T) {
	f, managed := managedGroupCreateFixture(t)
	installManagedDeletionAdmissionFixture(t, f.nativeFixture)
	created, err := managed.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "deletion-observe", "deletion-observe-create"))
	if err != nil {
		t.Fatal("create the actual managed source", err)
	}
	live, err := managed.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "deletion-observe", "deletion-observe-live"))
	if err != nil {
		t.Fatal("create a live sibling under the same provider", err)
	}
	admission := finishManagedDeletionBulkScope(t, f, managed, created)
	sibling := admitManagedDeletionBulkScope(t, f, managed, "deletion-observe-pending-sibling")
	source := selectManagedDeletionObservationSource(t, managed, admission.Connection)
	before := managedDirectoryDeletionSourceState(t, f)
	if err := source.ObservePendingDeletion(f.ctx, admission); err != nil {
		t.Fatal("observe the exact real pending deletion without restoring a bearer", err)
	}

	for _, tc := range []struct {
		name   string
		change func(*ConnectionDeletionBulkScope)
	}{
		{"tenant", func(s *ConnectionDeletionBulkScope) { s.Connection.TenantID = "AAAAAAAAAAAAAAAAAAAAAQ" }},
		{"organization", func(s *ConnectionDeletionBulkScope) { s.Connection.OrganizationID = "AAAAAAAAAAAAAAAAAAAAAg" }},
		{"provider", func(s *ConnectionDeletionBulkScope) { s.Connection.ProviderID = "different-provider" }},
		{"connection", func(s *ConnectionDeletionBulkScope) { s.Connection.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAAAw" }},
		{"cascade", func(s *ConnectionDeletionBulkScope) { s.CascadeID = "AAAAAAAAAAAAAAAAAAAABA" }},
		{"generation", func(s *ConnectionDeletionBulkScope) { s.Generation++ }},
		{"aggregate version", func(s *ConnectionDeletionBulkScope) { s.AggregateVersion++ }},
		{"trigger", func(s *ConnectionDeletionBulkScope) { s.TriggerEventID = strings.Repeat("a", 64) }},
		{"malformed trigger", func(s *ConnectionDeletionBulkScope) { s.TriggerEventID = "not-an-event" }},
		{"missing connection", func(s *ConnectionDeletionBulkScope) { s.Connection.ProviderConnectionID = "" }},
		{"zero generation", func(s *ConnectionDeletionBulkScope) { s.Generation = 0 }},
		{"zero aggregate version", func(s *ConnectionDeletionBulkScope) { s.AggregateVersion = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requested := admission
			tc.change(&requested)
			if err := source.ObservePendingDeletion(f.ctx, requested); !errors.As(err, new(identity.ForbiddenError)) {
				t.Fatal("a foreign, changed or malformed admission did not fail closed", err)
			}
			if requested.valid() {
				selected := selectManagedDeletionObservationSource(t, managed, requested.Connection)
				if err := selected.ObservePendingDeletion(f.ctx, requested); !errors.As(err, new(identity.ForbiddenError)) {
					t.Fatal("reselecting a valid foreign scope bypassed the original admission", err)
				}
			}
		})
	}
	if err := source.ObservePendingDeletion(f.ctx, sibling); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("an independently admitted sibling retargeted the selected owner", err)
	}
	liveScope := admission
	liveScope.Connection = live.Connection.Scope()
	if err := selectManagedDeletionObservationSource(t, managed, liveScope.Connection).ObservePendingDeletion(f.ctx, liveScope); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("a live sibling was reported as the original pending deletion", err)
	}
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	if err := source.ObservePendingDeletion(ctx, admission); !errors.Is(err, context.Canceled) {
		t.Fatal("a canceled caller received a pending observation", err)
	}
	if err := source.ObservePendingDeletion(nil, admission); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatal("a missing context did not reject the read", err)
	}
	var absent *ManagedDirectoryStartSource
	if err := absent.ObservePendingDeletion(f.ctx, admission); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("an absent selector observed an admission", err)
	}
	if after := managedDirectoryDeletionSourceState(t, f); after != before {
		t.Fatal("detached reads changed SCIM, identity, membership or deletion admission state")
	}

	t.Run("read does not lock the pending source", func(t *testing.T) {
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(f.ctx)
		var admitted bool
		if err := tx.QueryRow(f.ctx, directorySyncPendingDeletionSQL, admission.args()...).Scan(&admitted); err != nil || !admitted {
			t.Fatal("hold the original authoritative Work locks", err)
		}
		ctx, cancel := context.WithTimeout(f.ctx, time.Second)
		defer cancel()
		if err := source.ObservePendingDeletion(ctx, admission); err != nil {
			t.Fatal("the detached snapshot waited for the source writer's row locks", err)
		}
	})

	f.pool.Raw().Close()
	if err := source.ObservePendingDeletion(f.ctx, admission); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("an unavailable primary was reported as a pending admission", err)
	}
}

func TestManagedDirectoryObservePendingDeletionRejectsChangedStoredBinding(t *testing.T) {
	for _, tc := range []struct {
		name, prepare, change string
	}{
		{name: "connection no longer pending", change: `UPDATE scim.connections SET state='active' WHERE connection_id=$1`},
		{name: "connection version changed", change: `UPDATE scim.connections SET version=version+1 WHERE connection_id=$1`},
		{name: "connection command changed", change: `UPDATE scim.connections SET command_id='AAAAAAAAAAAAAAAAAAAAAQ' WHERE connection_id=$1`},
		{name: "original trigger changed", change: `UPDATE scim.connection_delete_cascades SET trigger_event_id=repeat('a',64) WHERE connection_id=$1`},
		{name: "unsupported manifest", prepare: `ALTER TABLE scim.connection_delete_cascades DROP CONSTRAINT connection_delete_cascades_manifest_version_check`,
			change: `UPDATE scim.connection_delete_cascades SET manifest_version='future-manifest' WHERE connection_id=$1`},
		{name: "missing SSO consumer", prepare: `ALTER TABLE scim.connection_delete_cascades DROP CONSTRAINT connection_delete_cascades_required_consumers_check`,
			change: `UPDATE scim.connection_delete_cascades SET required_consumers=required_consumers-'sso' WHERE connection_id=$1`},
		{name: "unsupported SSO consumer", prepare: `ALTER TABLE scim.connection_delete_cascades DROP CONSTRAINT connection_delete_cascades_required_consumers_check`,
			change: `UPDATE scim.connection_delete_cascades SET required_consumers=jsonb_set(required_consumers,'{sso}','2') WHERE connection_id=$1`},
		{name: "malformed SSO consumer", prepare: `ALTER TABLE scim.connection_delete_cascades DROP CONSTRAINT connection_delete_cascades_required_consumers_check`,
			change: `UPDATE scim.connection_delete_cascades SET required_consumers=jsonb_set(required_consumers,'{sso}','"1"') WHERE connection_id=$1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, managed := managedGroupCreateFixture(t)
			installManagedDeletionAdmissionFixture(t, f.nativeFixture)
			admission := admitManagedDeletionBulkScope(t, f, managed, "deletion-observe-stored")
			source := selectManagedDeletionObservationSource(t, managed, admission.Connection)
			if tc.prepare != "" {
				if _, err := f.pool.Raw().Exec(f.ctx, tc.prepare); err != nil {
					t.Fatal("allow an unsupported restored admission only in the isolated test", err)
				}
			}
			if tag, err := f.pool.Raw().Exec(f.ctx, tc.change, string(admission.Connection.ProviderConnectionID)); err != nil || tag.RowsAffected() != 1 {
				t.Fatal("change only the selected stored binding", err)
			}
			before := managedDirectoryDeletionSourceState(t, f)
			if err := source.ObservePendingDeletion(f.ctx, admission); !errors.As(err, new(identity.ForbiddenError)) {
				t.Fatal("a changed or unsupported stored admission was accepted", err)
			}
			if after := managedDirectoryDeletionSourceState(t, f); after != before {
				t.Fatal("a rejected detached observation rewrote the stored admission")
			}
		})
	}
}

func TestManagedDirectoryObservePendingDeletionRepresentativePlans(t *testing.T) {
	f, service, dense := managedDeletionBulkFixture(t)
	sparse := admitManagedDeletionBulkScope(t, f, service, "deletion-observe-plan-sparse")
	acquired, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal("bound the detached point-read measurements", err)
	}
	seedManagedDeletionBulkPlanAdmissions(t, f, connection, dense)
	var engine, columns, indexes string
	var admissions int64
	if err := connection.QueryRow(f.ctx, `SELECT version(),
 (SELECT jsonb_agg(jsonb_build_array(c.relname,a.attname,format_type(a.atttypid,a.atttypmod)) ORDER BY c.relname,a.attnum)::text
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
 WHERE a.attrelid IN('scim.connections'::regclass,'scim.connection_delete_cascades'::regclass) AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(pg_get_indexdef(indexrelid) ORDER BY indexrelid)::text FROM pg_index
 WHERE indrelid IN('scim.connections'::regclass,'scim.connection_delete_cascades'::regclass) AND indisvalid AND indisready),
 (SELECT count(*) FROM scim.connection_delete_cascades)`).Scan(&engine, &columns, &indexes, &admissions); err != nil || admissions != 2002 {
		t.Fatal("capture the existing representative point-read context", err, admissions)
	}
	t.Logf("%s; admissions=%d; dense provider=2001, sparse provider=1; two real native admissions plus 2000 unrelated synthetic admissions; columns=%s; indexes=%s", engine, admissions, columns, indexes)
	prepareManagedPointQuery(t, f.nativeFixture, connection, "directory-deletion-observe", directorySyncObservePendingDeletionSQL,
		[]uint32{25, 25, 25, 25, 25, 1700, 1700, 25})
	for _, selected := range []struct {
		name  string
		scope ConnectionDeletionBulkScope
	}{{"dense", dense}, {"sparse", sparse}} {
		for _, miss := range []bool{false, true} {
			name, want := selected.name+"/hit", 1
			args := selected.scope.args()
			if miss {
				name, want = selected.name+"/missing-trigger", 0
				args[7] = strings.Repeat("0", 64)
			}
			t.Run(name, func(t *testing.T) {
				measureManagedPointQuery(t, f.nativeFixture, connection, "directory-deletion-observe", directorySyncObservePendingDeletionSQL,
					args, want, 1, []string{"connections", "connection_delete_cascades"},
					func(row []any) bool { return len(row) == 1 && row[0] == true })
			})
		}
	}
	t.Log("incremental detached read only: one unlocked exact SQL/call, at most one examined row per authority relation; warm isolated serial samples include result transfer, exclude pool acquisition and complete SSO status latency; no production or concurrent-load claim")
}
