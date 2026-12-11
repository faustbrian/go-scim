//go:build integration

package scimpostgres

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

func TestConnectionDeletionSettlementMigrationPreservesPopulatedPendingUpgrade(t *testing.T) {
	for _, nullableAdmission := range []bool{false, true} {
		t.Run(fmt.Sprintf("nullable_hold_%t", nullableAdmission), func(t *testing.T) {
			f := newConnectionDeletionSettlementMigrationFixture(t, nullableAdmission)
			seedConnectionDeletionSettlementAdmission(t, f, 1, true, "7")
			seedConnectionDeletionSettlementAdmission(t, f, 2, false, "7")
			if nullableAdmission {
				seedConnectionDeletionSettlementAdmission(t, f, 3, nil, "7")
			}
			before := connectionDeletionSettlementAdmissionSnapshot(t, f)
			connectionsBefore := connectionDeletionSettlementConnectionSnapshot(t, f)
			steps := connectionDeletionSettlementMigrationSteps(t, f)
			applyManagedDeletionFixtureMigration(t, f, steps[0])
			assertConnectionDeletionSettlementShapeValidation(t, f, false, true)
			if connectionDeletionSettlementAdmissionSnapshot(t, f) != before {
				t.Fatal("expansion rewrote frozen admission bytes")
			}
			cascade := connectionDeletionSettlementMigrationID(41)
			if _, err := f.pool.Raw().Exec(f.ctx, connectionDeletionSettlementGuardTransitionSQL, cascade,
				connectionDeletionSettlementMigrationID(121), fmt.Sprintf("%064x", 101)); !managedMigrationSQLState(err, "23514") {
				t.Fatal("expansion activated terminal state before validation", err)
			}
			for i := 1; i <= 2; i++ {
				if err := pgx.BeginFunc(f.ctx, f.pool.Raw(), func(tx pgx.Tx) error {
					_, err := tx.Exec(f.ctx, steps[3].UpSQL())
					return err
				}); !managedMigrationSQLState(err, "55000") {
					t.Fatal("activation did not fail closed before both exact indexes were ready", i, err)
				}
				applyConnectionDeletionSettlementIndex(t, f, steps[i])
			}
			applyManagedDeletionFixtureMigration(t, f, steps[3])
			assertConnectionDeletionSettlementShapeValidation(t, f, true, false)
			if connectionDeletionSettlementAdmissionSnapshot(t, f) != before || connectionDeletionSettlementConnectionSnapshot(t, f) != connectionsBefore {
				t.Fatal("upgrade changed an admission, connection or managed mapping")
			}
			// The legacy writer supplies no terminal fields and must remain usable.
			seedConnectionDeletionSettlementAdmission(t, f, 4, false, "7")
			var allEmpty bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT bool_and(state='pending' AND
 num_nonnulls(terminal_command_id,terminal_event_id,terminal_version,terminal_at,settled_hold_revision)=0)
 FROM scim.connection_delete_cascades`).Scan(&allEmpty); err != nil || !allEmpty {
				t.Fatal("upgrade fabricated terminal custody or rejected the legacy pending shape", err)
			}
			var typeName, nullable string
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT data_type,is_nullable FROM information_schema.columns
 WHERE table_schema='scim' AND table_name='connection_delete_cascades' AND column_name='legal_hold'`).Scan(&typeName, &nullable); err != nil || typeName != "boolean" || (nullable == "YES") != nullableAdmission {
				t.Fatal("upgrade changed the original legal-hold column contract", typeName, nullable, err)
			}
			var exactColumns bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*)=5 AND bool_and(is_nullable='YES' AND column_default IS NULL AND CASE column_name
 WHEN 'terminal_command_id' THEN data_type='text' AND collation_name='C'
 WHEN 'terminal_event_id' THEN data_type='text' AND collation_name='C'
 WHEN 'terminal_version' THEN data_type='numeric' AND numeric_scale IS NULL
 WHEN 'terminal_at' THEN data_type='timestamp with time zone'
 WHEN 'settled_hold_revision' THEN data_type='bigint'
 ELSE false END)
 FROM information_schema.columns WHERE table_schema='scim' AND table_name='connection_delete_cascades'
 AND column_name IN('terminal_command_id','terminal_event_id','terminal_version','terminal_at','settled_hold_revision')`).Scan(&exactColumns); err != nil || !exactColumns {
				t.Fatal("terminal columns changed nullable, exact-value or collation semantics", err)
			}
		})
	}
}

func TestConnectionDeletionSettlementMigrationGuardsTerminalCustodyOnly(t *testing.T) {
	f := newConnectionDeletionSettlementMigrationFixture(t, true)
	cascade := seedConnectionDeletionSettlementAdmission(t, f, 1, nil, "7")
	for _, step := range connectionDeletionSettlementMigrationSteps(t, f) {
		applyConnectionDeletionSettlementMigration(t, f, step)
	}
	before := connectionDeletionSettlementAdmissionSnapshot(t, f)
	connectionsBefore := connectionDeletionSettlementConnectionSnapshot(t, f)
	for _, tc := range []struct {
		name string
		set  []string
	}{
		{"missing command", []string{"terminal_command_id=NULL"}},
		{"missing event", []string{"terminal_event_id=NULL"}},
		{"missing version", []string{"terminal_version=NULL"}},
		{"missing time", []string{"terminal_at=NULL"}},
		{"missing hold revision", []string{"settled_hold_revision=NULL"}},
		{"zero hold revision", []string{"settled_hold_revision=0"}},
		{"negative hold revision", []string{"settled_hold_revision=-1"}},
		{"noncanonical command", []string{"terminal_command_id='AAAAAAAAAAAAAAAAAAAAAB'"}},
		{"zero command", []string{"terminal_command_id=repeat('A',22)"}},
		{"admission command", []string{"terminal_command_id=command_id"}},
		{"uppercase event", []string{"terminal_event_id=repeat('A',64)"}},
		{"short event", []string{"terminal_event_id=repeat('a',63)"}},
		{"admission event", []string{"terminal_event_id=trigger_event_id"}},
		{"same version", []string{"terminal_version=aggregate_version"}},
		{"skipped version", []string{"terminal_version=aggregate_version+2"}},
		{"fractional version", []string{"terminal_version=8.1"}},
		{"not a number version", []string{"terminal_version='NaN'"}},
		{"infinite version", []string{"terminal_version='Infinity'"}},
		{"infinite observation", []string{"terminal_at='infinity'"}},
		{"negative infinite observation", []string{"terminal_at='-infinity'"}},
		{"early observation", []string{"terminal_at=requested_at-interval '1 microsecond'"}},
		{"pending metadata", []string{"state='pending'"}},
		{"unknown terminal state", []string{"state='archived'"}},
		{"tenant change", []string{"tenant_id='different-tenant'"}},
		{"organization change", []string{"organization_id='different-organization'"}},
		{"provider change", []string{"provider_id='different-provider'"}},
		{"connection change", []string{"connection_id='AAAAAAAAAAAAAAAAAAAACA'"}},
		{"cascade change", []string{"cascade_id='AAAAAAAAAAAAAAAAAAAACA'"}},
		{"generation change", []string{"generation=2"}},
		{"original command change", []string{"command_id='AAAAAAAAAAAAAAAAAAAACA'"}},
		{"aggregate change", []string{"aggregate_version=8", "terminal_version=9"}},
		{"manifest change", []string{"manifest_version='other'"}},
		{"consumer set change", []string{"required_consumers='{}'"}},
		{"trigger change", []string{"trigger_event_id=repeat('b',64)"}},
		{"trigger schema change", []string{"trigger_schema_version=2"}},
		{"requested time change", []string{"requested_at=requested_at+interval '1 second'"}},
		{"deadline change", []string{"deadline=deadline+interval '1 second'"}},
		{"original nullable hold change", []string{"legal_hold=false"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.pool.Raw().Exec(f.ctx, connectionDeletionSettlementCandidateSQL(tc.set), cascade,
				connectionDeletionSettlementMigrationID(121), fmt.Sprintf("%064x", 101))
			if !managedMigrationSQLState(err, "23514") {
				t.Fatal("malformed terminal shape or altered original was accepted", err)
			}
		})
	}
	if connectionDeletionSettlementAdmissionSnapshot(t, f) != before {
		t.Fatal("rejected terminal candidates changed the original admission")
	}
	// This is guard-only shape proof: no hold decision, consumer checkpoint,
	// connection mutation, kernel command or event publication is fabricated.
	if _, err := f.pool.Raw().Exec(f.ctx, connectionDeletionSettlementGuardTransitionSQL, cascade,
		connectionDeletionSettlementMigrationID(121), fmt.Sprintf("%064x", 101)); err != nil {
		t.Fatal("guard rejected a complete terminal shape after the reporting deadline", err)
	}
	if connectionDeletionSettlementAdmissionSnapshot(t, f) != before || connectionDeletionSettlementConnectionSnapshot(t, f) != connectionsBefore {
		t.Fatal("guard-only transition modified frozen admission or live connection authority")
	}
	for _, statement := range []string{
		`UPDATE scim.connection_delete_cascades SET state='pending',terminal_command_id=NULL,terminal_event_id=NULL,terminal_version=NULL,terminal_at=NULL,settled_hold_revision=NULL`,
		`UPDATE scim.connection_delete_cascades SET terminal_command_id='AAAAAAAAAAAAAAAAAAAACA'`,
		`UPDATE scim.connection_delete_cascades SET terminal_event_id=repeat('b',64)`,
		`UPDATE scim.connection_delete_cascades SET terminal_version=9`,
		`UPDATE scim.connection_delete_cascades SET terminal_at=terminal_at+interval '1 second'`,
		`UPDATE scim.connection_delete_cascades SET settled_hold_revision=3`,
		`UPDATE scim.connection_delete_cascades SET state=state`,
		`DELETE FROM scim.connection_delete_cascades`,
		`TRUNCATE scim.connection_delete_cascades`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement); !managedMigrationSQLState(err, "23514") {
			t.Fatal("committed terminal custody was replaceable, reopenable or removable", statement, err)
		}
	}
}

func TestConnectionDeletionSettlementMigrationRejectsDirectTerminalAndDuplicateIdentities(t *testing.T) {
	f := newConnectionDeletionSettlementMigrationFixture(t, true)
	first := seedConnectionDeletionSettlementAdmission(t, f, 1, true, "7")
	second := seedConnectionDeletionSettlementAdmission(t, f, 2, false, "7")
	overflow := seedConnectionDeletionSettlementAdmission(t, f, 3, nil, "18446744073709551615")
	lastVersion := seedConnectionDeletionSettlementAdmission(t, f, 4, nil, "18446744073709551614")
	for _, step := range connectionDeletionSettlementMigrationSteps(t, f) {
		applyConnectionDeletionSettlementMigration(t, f, step)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.connection_delete_cascades
 SELECT tenant_id,organization_id,provider_id,connection_id,cascade_id,generation,command_id,
 aggregate_version,manifest_version,required_consumers,trigger_event_id,trigger_schema_version,
 requested_at,deadline,legal_hold,'deleted',$2,$3,8,requested_at,2
 FROM scim.connection_delete_cascades WHERE cascade_id=$1`, first,
		connectionDeletionSettlementMigrationID(121), fmt.Sprintf("%064x", 101)); !managedMigrationSQLState(err, "23514") {
		t.Fatal("direct terminal insertion bypassed the admission transition", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, connectionDeletionSettlementGuardTransitionSQL, first,
		connectionDeletionSettlementMigrationID(121), fmt.Sprintf("%064x", 101)); err != nil {
		t.Fatal("terminal shape must preserve even an original affirmative hold", err)
	}
	for _, tc := range []struct{ name, command, event string }{
		{"command", connectionDeletionSettlementMigrationID(121), fmt.Sprintf("%064x", 102)},
		{"event", connectionDeletionSettlementMigrationID(122), fmt.Sprintf("%064x", 101)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := f.pool.Raw().Exec(f.ctx, connectionDeletionSettlementGuardTransitionSQL, second, tc.command, tc.event); !managedMigrationSQLState(err, "23505") {
				t.Fatal("terminal identity was reusable across settled cascades", err)
			}
		})
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connection_delete_cascades SET state='deleted',
 terminal_command_id=$2,terminal_event_id=$3,terminal_version=18446744073709551616,
 terminal_at=requested_at,settled_hold_revision=1 WHERE cascade_id=$1`, overflow,
		connectionDeletionSettlementMigrationID(123), fmt.Sprintf("%064x", 103)); !managedMigrationSQLState(err, "23514") {
		t.Fatal("maximum admitted aggregate version overflowed into terminal custody", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connection_delete_cascades SET legal_hold=true WHERE cascade_id=$1`, second); !managedMigrationSQLState(err, "23514") {
		t.Fatal("pending original could be changed after expansion", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connection_delete_cascades SET state='deleted',
 terminal_command_id=$2,terminal_event_id=$3,terminal_version=aggregate_version+1,
 terminal_at=requested_at,settled_hold_revision=1 WHERE cascade_id=$1`, lastVersion,
		connectionDeletionSettlementMigrationID(124), fmt.Sprintf("%064x", 104)); err != nil {
		t.Fatal("last representable terminal version or exact requested observation was rejected", err)
	}
}

func TestConnectionDeletionSettlementMigrationActivationRequiresExactValidIndexes(t *testing.T) {
	for _, invalidBuild := range []bool{false, true} {
		t.Run(fmt.Sprintf("invalid_build_%t", invalidBuild), func(t *testing.T) {
			f := newConnectionDeletionSettlementMigrationFixture(t, true)
			seedConnectionDeletionSettlementAdmission(t, f, 1, nil, "7")
			seedConnectionDeletionSettlementAdmission(t, f, 2, nil, "7")
			steps := connectionDeletionSettlementMigrationSteps(t, f)
			applyManagedDeletionFixtureMigration(t, f, steps[0])
			statement := `CREATE INDEX CONCURRENTLY connection_delete_cascades_terminal_command_unique
 ON scim.connection_delete_cascades (terminal_command_id) WHERE terminal_command_id IS NOT NULL`
			if invalidBuild {
				// A failed concurrent uniqueness build leaves an unusable index.
				statement = `CREATE UNIQUE INDEX CONCURRENTLY connection_delete_cascades_terminal_command_unique
 ON scim.connection_delete_cascades (state)`
			}
			_, err := f.pool.Raw().Exec(f.ctx, statement)
			if invalidBuild && !managedMigrationSQLState(err, "23505") {
				t.Fatal("fixture did not leave a failed concurrent build", err)
			}
			if !invalidBuild && err != nil {
				t.Fatal("create wrong nonunique lookalike index", err)
			}
			applyConnectionDeletionSettlementIndex(t, f, steps[2])
			if err := pgx.BeginFunc(f.ctx, f.pool.Raw(), func(tx pgx.Tx) error {
				_, err := tx.Exec(f.ctx, steps[3].UpSQL())
				return err
			}); !managedMigrationSQLState(err, "55000") {
				t.Fatal("activation trusted an index name without its exact valid unique shape", err)
			}
			assertConnectionDeletionSettlementShapeValidation(t, f, false, true)
		})
	}
}

func newConnectionDeletionSettlementMigrationFixture(t *testing.T, nullableAdmission bool) *nativeFixture {
	t.Helper()
	f := newNativeFixture(t)
	installManagedConnectionFixtureMigration(t, f)
	seedManagedDeletionMigrationConnection(t, f)
	for _, step := range managedDeletionFixtureMigrations(t, f) {
		applyManagedDeletionFixtureMigration(t, f, step)
	}
	if nullableAdmission {
		steps, err := (ManagedConnectionDeletionHoldMigrationSource{Version: 46}).Load(f.ctx)
		if err != nil {
			t.Fatal("load nullable original hold", err)
		}
		applyManagedDeletionFixtureMigration(t, f, steps[0])
	}
	return f
}

func seedConnectionDeletionSettlementAdmission(t *testing.T, f *nativeFixture, n byte, hold any, aggregate string) string {
	t.Helper()
	connection := connectionDeletionSettlementMigrationID(10 + n)
	cascade := connectionDeletionSettlementMigrationID(40 + n)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.connections
 (tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,
 version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT tenant_id,organization_id,provider_id,$1,credential_id,credential_digest,configuration_digest,
 version,state,expires_at,authority_version,organization_credential_version,$2,effect_digest
 FROM scim.connections WHERE connection_id='AAAAAAAAAAAAAAAAAAAAAw'`, connection, connectionDeletionSettlementMigrationID(100+n)); err != nil {
		t.Fatal("seed distinct connection before pending admission", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.connection_delete_cascades
 (tenant_id,organization_id,provider_id,connection_id,cascade_id,generation,command_id,
 aggregate_version,manifest_version,required_consumers,trigger_event_id,trigger_schema_version,
 requested_at,deadline,legal_hold,state)
 VALUES('AAAAAAAAAAAAAAAAAAAAAQ','AAAAAAAAAAAAAAAAAAAAAg','managed-provider',$1,$2,1,$3,
 $4::numeric,'identity-lifecycle-consumers-v1','{"scim":1,"scim/organization":1,"sso":1,"audit":1}',$5,1,
 '2026-11-30 04:00:00+00','2026-11-30 05:00:00+00',$6::boolean,'pending')`,
		connection, cascade, connectionDeletionSettlementMigrationID(70+n), aggregate, fmt.Sprintf("%064x", n), hold); err != nil {
		t.Fatal("seed exact legacy pending admission", err)
	}
	return cascade
}

func connectionDeletionSettlementMigrationID(n byte) string {
	var id [16]byte
	id[15] = n
	return base64.RawURLEncoding.EncodeToString(id[:])
}

func connectionDeletionSettlementMigrationSteps(t *testing.T, f *nativeFixture) []migrations.Migration {
	t.Helper()
	steps, err := (ConnectionDeletionSettlementMigrationSource{Version: 91, CommandIndexVersion: 92, EventIndexVersion: 93, ValidationVersion: 94}).Load(f.ctx)
	if err != nil || len(steps) != 4 {
		t.Fatal("load terminal custody phases", err)
	}
	return steps
}

func applyConnectionDeletionSettlementMigration(t *testing.T, f *nativeFixture, step migrations.Migration) {
	t.Helper()
	if step.TransactionMode() == migrations.TransactionModeNone {
		applyConnectionDeletionSettlementIndex(t, f, step)
		return
	}
	applyManagedDeletionFixtureMigration(t, f, step)
}

func applyConnectionDeletionSettlementIndex(t *testing.T, f *nativeFixture, step migrations.Migration) {
	t.Helper()
	if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
		t.Fatal("build exact terminal identity index outside a transaction", err)
	}
}

func assertConnectionDeletionSettlementShapeValidation(t *testing.T, f *nativeFixture, validated, pendingOnly bool) {
	t.Helper()
	var gotValidated, gotPendingOnly bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT convalidated FROM pg_constraint WHERE conrelid='scim.connection_delete_cascades'::regclass AND conname='connection_delete_cascades_terminal_check'),
 EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='scim.connection_delete_cascades'::regclass AND conname='connection_delete_cascades_state_check')`).Scan(&gotValidated, &gotPendingOnly); err != nil || gotValidated != validated || gotPendingOnly != pendingOnly {
		t.Fatal("terminal shape validation or pending-only activation order changed", gotValidated, gotPendingOnly, err)
	}
}

func connectionDeletionSettlementAdmissionSnapshot(t *testing.T, f *nativeFixture) string {
	t.Helper()
	var snapshot string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_agg((to_jsonb(d)-ARRAY[
 'state','terminal_command_id','terminal_event_id','terminal_version','terminal_at','settled_hold_revision']) ORDER BY cascade_id)::text
 FROM scim.connection_delete_cascades d`).Scan(&snapshot); err != nil {
		t.Fatal("snapshot frozen admission including original nullable legal hold", err)
	}
	return snapshot
}

func connectionDeletionSettlementConnectionSnapshot(t *testing.T, f *nativeFixture) string {
	t.Helper()
	var snapshot string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY connection_id) FROM scim.connections c),
 'managed',(SELECT jsonb_agg(to_jsonb(m) ORDER BY connection_id) FROM scim.managed_connections m))::text`).Scan(&snapshot); err != nil {
		t.Fatal("snapshot live connection authority and managed mappings", err)
	}
	return snapshot
}

const connectionDeletionSettlementGuardTransitionSQL = `UPDATE scim.connection_delete_cascades SET
 state='deleted',terminal_command_id=$2,terminal_event_id=$3,terminal_version=aggregate_version+1,
 terminal_at='2026-11-30 06:00:00+00',settled_hold_revision=2 WHERE cascade_id=$1`

// Override a complete candidate before UPDATE so each malformed value reaches
// the same transition guard, rather than a second immutable-terminal update.
func connectionDeletionSettlementCandidateSQL(overrides []string) string {
	assignments := []string{
		"state='deleted'", "terminal_command_id=$2", "terminal_event_id=$3", "terminal_version=8",
		"terminal_at='2026-11-30 06:00:00+00'", "settled_hold_revision=2",
	}
	for _, replacement := range overrides {
		column, _, _ := strings.Cut(replacement, "=")
		found := false
		for i, assignment := range assignments {
			if strings.HasPrefix(assignment, column+"=") {
				assignments[i] = replacement
				found = true
				break
			}
		}
		if !found {
			assignments = append(assignments, replacement)
		}
	}
	return "UPDATE scim.connection_delete_cascades SET " + strings.Join(assignments, ",") +
		" FROM (VALUES($1::text,$2::text,$3::text)) AS input(cascade,command,event) WHERE cascade_id=input.cascade"
}
