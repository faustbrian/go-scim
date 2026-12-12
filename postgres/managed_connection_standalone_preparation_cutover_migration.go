package scimpostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// ManagedConnectionStandalonePreparationCutoverMigrationSource stops new
// unannotated retained input in the native managed standalone User PATCH
// namespace. This is a separately selected rollout boundary: first install
// the kernel disposition/provenance histories and the unchanged
// ManagedConnectionStandalonePreparationGuardMigrationSource, then upgrade
// every provisioning writer to WithStandalonePatchPreparationProvenance,
// and only then apply this source on the same primary. Loading it does not
// select writer behavior or verify that the application rollout is complete.
// Version must be an unused later positive signed-ledger version.
//
// Historical rows are neither scanned nor changed. Exact prior request-key
// conflict replays remain possible without new custody; the kernel still
// validates retained intent, input and authorization. Annotated inserts keep
// the existing current-connection/profile guard. Unrelated routes and
// namespaces are unchanged. This establishes no historical legacy absence,
// erasure, settlement readiness or cascade closure.
//
// Installation takes a short metadata lock with transaction-local timeouts.
// The migration is forward-only. Reverting application code must retain the
// trigger and annotated writer selection; an unupgraded writer cannot retain
// new managed PATCH input after cutover. The installer needs TRIGGER on the
// mapping table and permission to create the SCIM function. Runtime uses the
// caller's SELECT privilege on the existing full request-key primary key;
// no grants, security-definer function or new storage are installed.
type ManagedConnectionStandalonePreparationCutoverMigrationSource struct {
	Version migrations.Version
}

var _ migrations.Source = ManagedConnectionStandalonePreparationCutoverMigrationSource{}

// Load declares one detached transactional cutover without I/O. Invalid input
// or cancellation returns no history; the caller owns rollout and installation.
func (s ManagedConnectionStandalonePreparationCutoverMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "scim_managed_connection_standalone_preparation_cutover",
		migrations.TransactionModeDefault, managedConnectionStandalonePreparationCutoverSQL, "")
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return []migrations.Migration{step}, nil
}

// identity/postgres request_key.go rereads the full immutable mapping after
// ON CONFLICT on exactly this primary key. BEFORE INSERT also runs for that
// deduplicated replay, including after retirement; allowing the existing key
// cannot insert new custody. Kernel UPDATE/DELETE/TRUNCATE immutability keeps
// that exception from becoming replacement custody. The predecessor guard
// remains unchanged for annotated inserts and its connection lock ordering.
const managedConnectionStandalonePreparationCutoverSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
LOCK TABLE identity.request_key_mappings IN SHARE ROW EXCLUSIVE MODE;
DO $cutover_prerequisite$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t
  JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid JOIN pg_catalog.pg_language l ON l.oid=p.prolang
  WHERE t.tgrelid='identity.request_key_mappings'::regclass
  AND t.tgname='scim_managed_standalone_preparation_connection_guard'
  AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgtype=7
  AND t.tgfoid=pg_catalog.to_regprocedure('scim.require_current_standalone_preparation_connection()')
  AND NOT p.prosecdef AND p.provolatile='v' AND l.lanname='plpgsql' AND p.proconfig=ARRAY['search_path=pg_catalog']
  AND p.prosrc=split_part($predecessor$` + managedConnectionStandalonePreparationGuardSQL + `$predecessor$,'$guard$',2)
  AND regexp_replace(pg_catalog.pg_get_triggerdef(t.oid),'[[:space:]()]|::text','','g')=
  'CREATETRIGGERscim_managed_standalone_preparation_connection_guardBEFOREINSERTONidentity.request_key_mappingsFOREACHROWWHENnew.scim_preparation_profileISNOTNULLANDnew.actor_kind=''service-account''ANDnew.method=''PATCH''ANDnew.route_id=''identity.scim.user-patch''ANDnew.namespace~''^scim-[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]-managed-patch-v1$''EXECUTEFUNCTIONscim.require_current_standalone_preparation_connection')
 OR EXISTS(SELECT 1 FROM (VALUES
  ('identity_scim_preparation_provenance_shape'),('identity_request_preparation_disposition_shape')
 ) e(name) WHERE NOT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid='identity.request_key_mappings'::regclass AND c.conname=e.name AND c.convalidated))
 OR EXISTS(SELECT 1 FROM (VALUES
  ('request_key_mapping_preparation_guard','identity.scim_standalone_preparation_guard()',23),
  ('request_key_mapping_immutable','identity.request_key_immutable()',42),
  ('scim_preparation_provenance_immutable','identity.keep_scim_preparation_provenance()',19)
 ) e(name,fn,trigger_type) WHERE NOT EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid='identity.request_key_mappings'::regclass AND t.tgname=e.name
  AND t.tgfoid=pg_catalog.to_regprocedure(e.fn) AND t.tgtype=e.trigger_type
  AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgqual IS NULL)) THEN
  RAISE EXCEPTION 'standalone preparation cutover requires installed native guards'
   USING ERRCODE='23514',CONSTRAINT='scim_managed_standalone_preparation_cutover_prerequisite';
 END IF;
END;
$cutover_prerequisite$;
CREATE FUNCTION scim.require_proven_standalone_preparation() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $cutover$
BEGIN
 IF EXISTS(SELECT 1 FROM identity.request_key_mappings r
  WHERE r.namespace=NEW.namespace AND r.tenant_id=NEW.tenant_id AND r.actor_id=NEW.actor_id
  AND r.actor_kind=NEW.actor_kind AND r.method=NEW.method AND r.route_id=NEW.route_id AND r.key_digest=NEW.key_digest) THEN
  RETURN NEW;
 END IF;
 RAISE EXCEPTION 'new managed standalone preparation requires provenance'
  USING ERRCODE='23514',CONSTRAINT='scim_managed_standalone_preparation_cutover_guard';
END;
$cutover$;
CREATE TRIGGER scim_managed_standalone_preparation_cutover_guard
BEFORE INSERT ON identity.request_key_mappings FOR EACH ROW
WHEN (NEW.request_preparation_ciphertext IS NOT NULL AND NEW.scim_preparation_profile IS NULL
 AND NEW.actor_kind='service-account' AND NEW.method='PATCH' AND NEW.route_id='identity.scim.user-patch'
 AND NEW.namespace ~ '^scim-[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]-managed-patch-v1$')
EXECUTE FUNCTION scim.require_proven_standalone_preparation();
COMMENT ON TRIGGER scim_managed_standalone_preparation_cutover_guard ON identity.request_key_mappings IS
 'Apply only after every native provisioning writer selects WithStandalonePatchPreparationProvenance. Historical custody is unchanged; this is not proof of legacy absence or settlement readiness.';`
