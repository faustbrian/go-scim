package scimpostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// ConnectionDeletionSettlementMigrationSource retains terminal custody beside
// the immutable original SCIM deletion admission. Install it after the managed
// deletion and nullable hold migrations, before selecting a native settlement
// writer. Use four unused, increasing positive signed-ledger versions.
//
// Expansion retains the installed pending-only CHECK. Each unique index builds
// concurrently in its own nontransactional phase. Run those phases on a
// dedicated migration connection with a short lock_timeout, restoring it
// afterwards. A failed build can leave an invalid index: inspect and explicitly
// remove that exact invalid index before retrying. Activation checks both exact
// indexes before validating the terminal shape and dropping the old CHECK.
//
// This schema does not settle a connection. The later native transaction must
// verify current aggregate, generation, authorization, clear hold revision and
// every consumer checkpoint, then mutate authority and publish atomically.
// settled_hold_revision records that transaction's clear-hold observation;
// the original nullable legal_hold remains frozen admission evidence, not an
// erasure permission. A reporting deadline breach must not forbid recovery
// (LIFECYCLE_CASCADES.md, SCIM connection deletion and reconciler rules).
// Application rollback retains both admission and terminal custody: no down
// migration erases committed lifecycle evidence.
type ConnectionDeletionSettlementMigrationSource struct {
	Version             migrations.Version
	CommandIndexVersion migrations.Version
	EventIndexVersion   migrations.Version
	ValidationVersion   migrations.Version
}

var _ migrations.Source = ConnectionDeletionSettlementMigrationSource{}

// Load declares deterministic forward-only phases without I/O. Invalid order
// or cancellation returns no partial history; the caller owns execution.
func (s ConnectionDeletionSettlementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.CommandIndexVersion <= s.Version ||
		s.EventIndexVersion <= s.CommandIndexVersion || s.ValidationVersion <= s.EventIndexVersion ||
		s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	phases := []struct {
		version migrations.Version
		name    string
		mode    migrations.TransactionMode
		sql     string
	}{
		{s.Version, "scim_connection_delete_settlement", migrations.TransactionModeDefault, connectionDeletionSettlementExpandSQL},
		{s.CommandIndexVersion, "scim_connection_delete_settlement_command_index", migrations.TransactionModeNone, connectionDeletionSettlementCommandIndexSQL},
		{s.EventIndexVersion, "scim_connection_delete_settlement_event_index", migrations.TransactionModeNone, connectionDeletionSettlementEventIndexSQL},
		{s.ValidationVersion, "scim_connection_delete_settlement_validate", migrations.TransactionModeDefault, connectionDeletionSettlementValidateSQL},
	}
	history := make([]migrations.Migration, 0, len(phases))
	for _, phase := range phases {
		step, err := migrations.NewMigration(phase.version, phase.name, phase.mode, phase.sql, "")
		if err != nil {
			return nil, ErrInvalidConfiguration
		}
		history = append(history, step)
	}
	return history, nil
}

const connectionDeletionSettlementExpandSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE scim.connection_delete_cascades
 ADD COLUMN terminal_command_id text COLLATE "C",
 ADD COLUMN terminal_event_id text COLLATE "C",
 ADD COLUMN terminal_version numeric,
 ADD COLUMN terminal_at timestamptz,
 ADD COLUMN settled_hold_revision bigint,
 ADD CONSTRAINT connection_delete_cascades_terminal_check CHECK (
  (state='pending' AND num_nonnulls(terminal_command_id,terminal_event_id,terminal_version,terminal_at,settled_hold_revision)=0)
  OR (state='deleted' AND num_nonnulls(terminal_command_id,terminal_event_id,terminal_version,terminal_at,settled_hold_revision)=5
   AND terminal_command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND terminal_command_id<>repeat('A',22)
   AND terminal_command_id<>command_id
   AND terminal_event_id ~ '^[0-9a-f]{64}$' AND terminal_event_id<>trigger_event_id
   AND aggregate_version<18446744073709551615 AND terminal_version=aggregate_version+1
   AND settled_hold_revision>0 AND isfinite(terminal_at) AND terminal_at>=requested_at)
 ) NOT VALID;

CREATE FUNCTION scim.keep_connection_delete_settlement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.state='pending' THEN RETURN NEW; END IF;
 ELSIF TG_OP='UPDATE' THEN
  IF OLD.state='pending' AND NEW.state='deleted'
   AND (NEW.tenant_id,NEW.organization_id,NEW.provider_id,NEW.connection_id,NEW.cascade_id,NEW.generation,
        NEW.command_id,NEW.aggregate_version,NEW.manifest_version,NEW.required_consumers,
        NEW.trigger_event_id,NEW.trigger_schema_version,NEW.requested_at,NEW.deadline,NEW.legal_hold)
    IS NOT DISTINCT FROM
       (OLD.tenant_id,OLD.organization_id,OLD.provider_id,OLD.connection_id,OLD.cascade_id,OLD.generation,
        OLD.command_id,OLD.aggregate_version,OLD.manifest_version,OLD.required_consumers,
        OLD.trigger_event_id,OLD.trigger_schema_version,OLD.requested_at,OLD.deadline,OLD.legal_hold)
  THEN RETURN NEW; END IF;
 END IF;
 RAISE EXCEPTION 'SCIM deletion admission and terminal custody must be retained'
  USING ERRCODE='23514', CONSTRAINT='scim_connection_delete_settlement_guard';
END;
$guard$;
CREATE TRIGGER scim_connection_delete_settlement_guard
 BEFORE INSERT OR UPDATE OR DELETE ON scim.connection_delete_cascades
 FOR EACH ROW EXECUTE FUNCTION scim.keep_connection_delete_settlement();
CREATE TRIGGER scim_connection_delete_settlement_truncate_guard
 BEFORE TRUNCATE ON scim.connection_delete_cascades
 FOR EACH STATEMENT EXECUTE FUNCTION scim.keep_connection_delete_settlement();`

const connectionDeletionSettlementCommandIndexSQL = `CREATE UNIQUE INDEX CONCURRENTLY connection_delete_cascades_terminal_command_unique
 ON scim.connection_delete_cascades (terminal_command_id) WHERE terminal_command_id IS NOT NULL;`

const connectionDeletionSettlementEventIndexSQL = `CREATE UNIQUE INDEX CONCURRENTLY connection_delete_cascades_terminal_event_unique
 ON scim.connection_delete_cascades (terminal_event_id) WHERE terminal_event_id IS NOT NULL;`

const connectionDeletionSettlementValidateSQL = `SET LOCAL lock_timeout='5s';
LOCK TABLE scim.connection_delete_cascades IN SHARE UPDATE EXCLUSIVE MODE;
DO $readiness$
DECLARE expected record;
BEGIN
 FOR expected IN SELECT * FROM (VALUES
  ('connection_delete_cascades_terminal_command_unique','terminal_command_id'),
  ('connection_delete_cascades_terminal_event_unique','terminal_event_id')
 ) AS indexes(name,column_name)
 LOOP
  IF NOT EXISTS (
   SELECT 1 FROM pg_catalog.pg_index i
   JOIN pg_catalog.pg_class k ON k.oid=i.indexrelid
   JOIN pg_catalog.pg_am m ON m.oid=k.relam AND m.amname='btree'
   WHERE i.indexrelid=pg_catalog.to_regclass('scim.'||expected.name)
   AND i.indrelid='scim.connection_delete_cascades'::regclass
   AND i.indisvalid AND i.indisready AND i.indislive AND i.indisunique AND i.indimmediate
   AND i.indnkeyatts=1 AND i.indnatts=1 AND i.indexprs IS NULL
   AND pg_catalog.pg_get_indexdef(i.indexrelid,1,true)=expected.column_name
   AND pg_catalog.pg_get_expr(i.indpred,i.indrelid)='('||expected.column_name||' IS NOT NULL)'
   AND i.indcollation[0]='pg_catalog."C"'::regcollation AND i.indoption[0]=0
  ) THEN
   RAISE EXCEPTION 'exact SCIM terminal custody index is not ready: %',expected.name
    USING ERRCODE='55000';
  END IF;
 END LOOP;
END;
$readiness$;
ALTER TABLE scim.connection_delete_cascades
 VALIDATE CONSTRAINT connection_delete_cascades_terminal_check;
ALTER TABLE scim.connection_delete_cascades
 DROP CONSTRAINT connection_delete_cascades_state_check;`
