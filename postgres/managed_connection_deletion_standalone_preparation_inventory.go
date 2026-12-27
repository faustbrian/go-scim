package scimpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"math"

	identity "github.com/faustbrian/go-identity"
)

const connectionDeletionStandalonePreparationPageMaximum = 32

// ConnectionDeletionStandalonePreparationInventoryScope selects an original
// pending managed deletion and its exact current explicit clear hold revision.
// It is a trusted dispatch selector, not authorization or an erasure permit.
type ConnectionDeletionStandalonePreparationInventoryScope struct {
	Inventory    ConnectionDeletionBulkScope
	HoldRevision uint64
}

// ConnectionDeletionStandalonePreparationPage contains only original command
// identities with known immutable connection provenance and retained encrypted
// PATCH input, in binary command-ID order (not encoded-string order). Pending
// and aborted originals are included; only exact disposition decides eligibility.
// NextAfter is the original canonical command identity of the last returned row
// when a lookahead exists, not a new token or an authorization credential.
//
// An empty page covers only known matches after the selected cursor in this
// snapshot. It proves neither aggregate closure nor absence of unknown legacy
// custody, unsupported pending/aborted disposal, or any other retained material.
type ConnectionDeletionStandalonePreparationPage struct {
	OriginalCommandIDs []identity.CommandID
	NextAfter          identity.CommandID
}

// ObserveConnectionDeletionStandalonePreparations reads one bounded primary
// snapshot for an already-authorized trusted deletion dispatcher. Do not expose
// it as an unauthenticated query or infer action authority from its result.
// It returns no secrets, preparation metadata, original results or journal state,
// performs no writes and never resumes provisioning. after is an original
// canonical command ID or empty; limit is 1..32, with one internal lookahead.
//
// Select provenance, unstarted retirement and the standalone disposition policy
// on this service first. Install the kernel provenance, disposition and
// unstarted-retirement histories, the populated provenance index and the native
// managed preparation guard on the same primary. Missing/unready prerequisites
// are Unavailable, not an empty page;
// a missing, stale or held deletion admission is Forbidden. The caller owns
// current dispatch authorization; the selected policy is not invoked or granted
// by this detached observation. Exact disposal must recheck its own authority.
func (s *ManagedConnectionService) ObserveConnectionDeletionStandalonePreparations(ctx context.Context,
	scope ConnectionDeletionStandalonePreparationInventoryScope, after identity.CommandID, limit uint16,
) (ConnectionDeletionStandalonePreparationPage, error) {
	var zero ConnectionDeletionStandalonePreparationPage
	if ctx == nil || s == nil || s.pool == nil || s.writer == nil {
		return zero, ErrInvalidConfiguration
	}
	writer := s.writer()
	if writer == nil || !writer.standalonePatchPreparationProvenance || !writer.unstartedStandalonePatchRetirement ||
		s.deletionStandalonePreparationPolicy == nil {
		return zero, identity.ForbiddenError{}
	}
	if !scope.Inventory.valid() || scope.HoldRevision == 0 || scope.HoldRevision > math.MaxInt64 ||
		limit == 0 || limit > connectionDeletionStandalonePreparationPageMaximum {
		return zero, identity.InvalidInputError{Field: "scim_deletion_standalone_preparation_inventory"}
	}
	cursor := []byte{}
	if after != "" {
		if _, err := identity.ParseCommandID(string(after)); err != nil {
			return zero, identity.InvalidInputError{Field: "scim_deletion_standalone_preparation_inventory"}
		}
		cursor, _ = base64.RawURLEncoding.DecodeString(string(after))
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	rows, err := s.pool.Raw().Query(ctx, observeConnectionDeletionStandalonePreparationsSQL,
		append(scope.Inventory.args(), int64(scope.HoldRevision), cursor, int64(limit)+1, managedConnectionStandalonePreparationGuardSQL)...)
	return readConnectionDeletionStandalonePreparationPage(ctx, rows, err, cursor, limit)
}

func readConnectionDeletionStandalonePreparationPage(ctx context.Context, rows connectionInventoryRows, err error,
	after []byte, limit uint16,
) (ConnectionDeletionStandalonePreparationPage, error) {
	var zero ConnectionDeletionStandalonePreparationPage
	if err != nil {
		return zero, managedConnectionReadError(ctx, err)
	}
	defer rows.Close()
	if limit == 0 || limit > connectionDeletionStandalonePreparationPageMaximum {
		return zero, identity.UnavailableError{}
	}
	commands := make([]identity.CommandID, 0, int(limit)+1)
	previous := after
	for rows.Next() {
		var ready, admitted bool
		var raw []byte
		if err := rows.Scan(&ready, &admitted, &raw); err != nil || !ready {
			return zero, identity.UnavailableError{}
		}
		if !admitted {
			return zero, identity.ForbiddenError{}
		}
		if raw == nil {
			if len(commands) != 0 || rows.Next() || rows.Err() != nil || ctx.Err() != nil {
				return zero, identity.UnavailableError{}
			}
			return zero, nil
		}
		id, parseErr := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(raw))
		if parseErr != nil || bytes.Compare(raw, previous) <= 0 || len(commands) >= int(limit)+1 {
			return zero, identity.UnavailableError{}
		}
		commands = append(commands, id)
		previous = bytes.Clone(raw)
	}
	if len(commands) == 0 || rows.Err() != nil || ctx.Err() != nil {
		return zero, identity.UnavailableError{}
	}
	if len(commands) > int(limit) {
		return ConnectionDeletionStandalonePreparationPage{OriginalCommandIDs: commands[:limit:limit], NextAfter: commands[limit-1]}, nil
	}
	return ConnectionDeletionStandalonePreparationPage{OriginalCommandIDs: commands}, nil
}

// Materialize readiness and exact admission before the scoped index seek.
// The tuple upper bound prevents an exhausted cursor from traversing another
// connection. No journal eligibility filter may hide a retained candidate.
const observeConnectionDeletionStandalonePreparationsSQL = `WITH readiness AS MATERIALIZED (
 SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_index i
 JOIN pg_catalog.pg_class k ON k.oid=i.indexrelid
 JOIN pg_catalog.pg_am m ON m.oid=k.relam AND m.amname='btree'
 WHERE i.indexrelid=pg_catalog.to_regclass('identity.identity_scim_preparation_live_scope')
 AND i.indrelid='identity.request_key_mappings'::regclass AND i.indisvalid AND i.indisready AND i.indislive
 AND i.indnkeyatts=5 AND i.indnatts=5 AND i.indexprs IS NULL
 AND i.indoption[0]=0 AND i.indoption[1]=0 AND i.indoption[2]=0 AND i.indoption[3]=0 AND i.indoption[4]=0
 AND pg_catalog.pg_get_expr(i.indpred,i.indrelid)='((scim_preparation_profile IS NOT NULL) AND (request_preparation_ciphertext IS NOT NULL))'
 AND ARRAY[pg_catalog.pg_get_indexdef(i.indexrelid,1,true),pg_catalog.pg_get_indexdef(i.indexrelid,2,true),
           pg_catalog.pg_get_indexdef(i.indexrelid,3,true),pg_catalog.pg_get_indexdef(i.indexrelid,4,true),pg_catalog.pg_get_indexdef(i.indexrelid,5,true)]
     = ARRAY['tenant_id','scim_preparation_organization_id','scim_preparation_provider_id','scim_preparation_connection_id','command_id'])
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
 WHERE conrelid='identity.request_key_mappings'::regclass AND conname='identity_scim_preparation_provenance_shape' AND convalidated)
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
 WHERE conrelid='identity.request_key_mappings'::regclass AND conname='identity_request_preparation_disposition_shape' AND convalidated)
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
 WHERE conrelid='identity.identity_command_id_claims'::regclass AND conname='identity_scim_preparation_retirement_shape' AND convalidated)
 AND NOT EXISTS(SELECT 1 FROM (VALUES
  ('identity.request_key_mappings'::regclass,'request_key_mapping_preparation_guard','identity.scim_standalone_preparation_guard()',23,false),
  ('identity.identity_command_id_claims'::regclass,'scim_preparation_retirement_immutable','identity.guard_scim_preparation_retirement()',31,false),
  ('identity.identity_command_id_claims'::regclass,'scim_preparation_retirement_no_truncate','identity.guard_scim_preparation_retirement()',34,false),
  ('identity.identity_command_id_claims'::regclass,'scim_preparation_retirement_requires_erasure','identity.require_scim_preparation_retirement_erased()',5,true)
 ) e(rel, name, fn, trigger_type, deferred) WHERE NOT EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid=e.rel AND t.tgname=e.name AND t.tgfoid=pg_catalog.to_regprocedure(e.fn) AND t.tgtype=e.trigger_type
  AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgdeferrable=e.deferred AND t.tginitdeferred=e.deferred
  AND (t.tgqual IS NOT NULL)=e.deferred AND (t.tgconstraint<>0)=e.deferred))
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t
 WHERE t.tgrelid='identity.request_key_mappings'::regclass AND t.tgname='scim_preparation_provenance_immutable'
 AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgtype=19
 AND t.tgfoid=pg_catalog.to_regprocedure('identity.keep_scim_preparation_provenance()') AND t.tgqual IS NULL)
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t
 JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid JOIN pg_catalog.pg_language l ON l.oid=p.prolang
 WHERE t.tgrelid='identity.request_key_mappings'::regclass AND t.tgname='scim_managed_standalone_preparation_connection_guard'
 AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgtype=7
 AND t.tgfoid=pg_catalog.to_regprocedure('scim.require_current_standalone_preparation_connection()')
 AND NOT p.prosecdef AND p.provolatile='v' AND l.lanname='plpgsql' AND p.proconfig=ARRAY['search_path=pg_catalog']
 AND p.prosrc=split_part($12,'$guard$',2)
 AND regexp_replace(pg_catalog.pg_get_triggerdef(t.oid),'[[:space:]()]|::text','','g')=
 'CREATETRIGGERscim_managed_standalone_preparation_connection_guardBEFOREINSERTONidentity.request_key_mappingsFOREACHROWWHENnew.scim_preparation_profileISNOTNULLANDnew.actor_kind=''service-account''ANDnew.method=''PATCH''ANDnew.route_id=''identity.scim.user-patch''ANDnew.namespace~''^scim-[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]-managed-patch-v1$''EXECUTEFUNCTIONscim.require_current_standalone_preparation_connection') AS usable
), target AS MATERIALIZED (
 SELECT d.tenant_id,d.organization_id,d.provider_id,d.connection_id,d.cascade_id,d.generation,d.command_id
 FROM readiness r CROSS JOIN scim.connection_delete_cascades d
 JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 LEFT JOIN scim.managed_connections m USING(tenant_id,organization_id,provider_id,connection_id)` + connectionDeletionHoldAdmissionWhere + `
 AND r.usable AND d.state='pending' AND c.state='deletion-pending'
 AND c.version=d.aggregate_version AND c.command_id=d.command_id
), admitted AS MATERIALIZED (
 SELECT t.* FROM target t CROSS JOIN LATERAL (
  SELECT revision,state FROM scim.connection_delete_hold_decisions
  WHERE cascade_id=t.cascade_id AND generation=t.generation ORDER BY revision DESC LIMIT 1
 ) h WHERE h.revision=$9::bigint AND h.state='clear'
), preparations AS MATERIALIZED (
 SELECT p.command_id FROM admitted a CROSS JOIN LATERAL (
  SELECT r.command_id FROM identity.request_key_mappings r
  WHERE r.scim_preparation_profile IS NOT NULL AND r.request_preparation_ciphertext IS NOT NULL
  AND (r.tenant_id,r.scim_preparation_organization_id,r.scim_preparation_provider_id,r.scim_preparation_connection_id,r.command_id)
      > (a.tenant_id,a.organization_id,a.provider_id,a.connection_id,$10::bytea)
  AND (r.tenant_id,r.scim_preparation_organization_id,r.scim_preparation_provider_id,r.scim_preparation_connection_id)
      <= (a.tenant_id,a.organization_id,a.provider_id,a.connection_id)
  ORDER BY r.tenant_id,r.scim_preparation_organization_id,r.scim_preparation_provider_id,r.scim_preparation_connection_id,r.command_id
  LIMIT $11
 ) p
)
SELECT r.usable,a.command_id IS NOT NULL,p.command_id
FROM readiness r LEFT JOIN admitted a ON true LEFT JOIN preparations p ON true ORDER BY p.command_id`
