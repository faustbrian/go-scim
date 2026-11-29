package scimpostgres

import (
	"context"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

const connectionDeletionBulkPageMaximum = 32

// ConnectionDeletionBulkScope identifies the original pending admission. A
// trusted cleanup caller supplies the fields from its admitted deletion event;
// this selector is not a credential or consumer acknowledgement.
type ConnectionDeletionBulkScope struct {
	Connection       scim.ConnectionScope
	CascadeID        organization.CascadeID
	Generation       uint64
	AggregateVersion uint64
	TriggerEventID   string
}

// ConnectionDeletionBulkParent is a detached observation of one retained Bulk
// parent. Incomplete is true if any declared child is still nonterminal. False
// does not establish the disposition of any other parent or cleanup consumer.
type ConnectionDeletionBulkParent struct {
	CommandID  identity.CommandID
	Incomplete bool
}

// ConnectionDeletionBulkPage contains only native parent command identities
// and child completion observations, ordered by CommandID. NextAfter is empty
// if this snapshot had no more parents strictly after the supplied cursor. A
// caller must not infer any result for the skipped prefix or close a cascade
// using this detached page.
type ConnectionDeletionBulkPage struct {
	Parents   []ConnectionDeletionBulkParent
	NextAfter identity.CommandID
}

// ObserveConnectionDeletionBulk reads a single primary snapshot for one exact
// pending managed deletion. The caller must already be authorized to handle
// that deletion; never expose this method as an unauthenticated query. It
// performs no writes, fetches no child payloads and does not use or reactivate
// provisioning credentials. after may be empty and limit must be 1..32.
// Install the Bulk and deletion histories and the inventory index before use.
// Missing, unavailable or inconsistent Bulk evidence is not an empty page.
func (s *ManagedConnectionService) ObserveConnectionDeletionBulk(ctx context.Context, scope ConnectionDeletionBulkScope, after identity.CommandID, limit uint16) (ConnectionDeletionBulkPage, error) {
	var zero ConnectionDeletionBulkPage
	if s == nil || s.pool == nil || s.writer == nil || ctx == nil {
		return zero, ErrInvalidConfiguration
	}
	if !scope.valid() || limit == 0 || limit > connectionDeletionBulkPageMaximum {
		return zero, identity.InvalidInputError{Field: "scim_deletion_bulk_inventory"}
	}
	if after != "" {
		if _, err := identity.ParseCommandID(string(after)); err != nil {
			return zero, identity.InvalidInputError{Field: "scim_deletion_bulk_inventory"}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	rows, err := s.pool.Raw().Query(ctx, observeConnectionDeletionBulkSQL,
		append(scope.args(), string(after), int64(limit)+1)...)
	return readConnectionDeletionBulkPage(ctx, rows, err, after, limit)
}

func (s ConnectionDeletionBulkScope) args() []any {
	c := s.Connection
	return []any{string(c.TenantID), string(c.OrganizationID), string(c.ProviderID), string(c.ProviderConnectionID),
		string(s.CascadeID), strconv.FormatUint(s.Generation, 10), strconv.FormatUint(s.AggregateVersion, 10), s.TriggerEventID}
}

func readConnectionDeletionBulkPage(ctx context.Context, rows connectionInventoryRows, err error, after identity.CommandID, limit uint16) (ConnectionDeletionBulkPage, error) {
	var zero ConnectionDeletionBulkPage
	if err != nil {
		return zero, managedConnectionReadError(ctx, err)
	}
	defer rows.Close()

	targets := make([]ConnectionDeletionBulkParent, 0, int(limit)+1)
	previous := after
	var seenRow bool
	for rows.Next() {
		var ready, admitted, ordinalsValid bool
		var parent *string
		var expected, observed, terminal int
		if err := rows.Scan(&ready, &admitted, &parent, &expected, &observed, &terminal, &ordinalsValid); err != nil || !ready {
			return zero, identity.UnavailableError{}
		}
		if !admitted {
			return zero, identity.ForbiddenError{}
		}
		if parent == nil {
			if seenRow || rows.Next() || rows.Err() != nil || ctx.Err() != nil {
				return zero, identity.UnavailableError{}
			}
			return zero, nil
		}
		seenRow = true
		id, err := identity.ParseCommandID(*parent)
		if err != nil || id <= previous || len(targets) >= int(limit)+1 ||
			expected < 1 || expected > 1000 || observed != expected || terminal < 0 || terminal > observed || !ordinalsValid {
			return zero, identity.UnavailableError{}
		}
		targets = append(targets, ConnectionDeletionBulkParent{CommandID: id, Incomplete: terminal != observed})
		previous = id
	}
	if !seenRow || rows.Err() != nil || ctx.Err() != nil {
		return zero, identity.UnavailableError{}
	}
	if len(targets) > int(limit) {
		return ConnectionDeletionBulkPage{Parents: targets[:limit:limit], NextAfter: targets[limit-1].CommandID}, nil
	}
	return ConnectionDeletionBulkPage{Parents: targets}, nil
}

func (s ConnectionDeletionBulkScope) valid() bool {
	if !configuredID(string(s.Connection.ProviderID)) || s.Generation == 0 || s.AggregateVersion < 2 || len(s.TriggerEventID) != 64 {
		return false
	}
	if _, err := identity.ParseSubjectID(string(s.Connection.TenantID)); err != nil {
		return false
	}
	if _, err := identity.ParseSubjectID(string(s.Connection.OrganizationID)); err != nil {
		return false
	}
	if _, err := scim.ParseConnectionID(string(s.Connection.ProviderConnectionID)); err != nil {
		return false
	}
	if _, err := organization.ParseCascadeID(string(s.CascadeID)); err != nil {
		return false
	}
	for i := range len(s.TriggerEventID) {
		b := s.TriggerEventID[i]
		if (b < '0' || b > '9') && (b < 'a' || b > 'f') {
			return false
		}
	}
	return true
}

// Check the actual scope index on the same snapshot. Materialize the exact
// admission and ordered parent limit before reading children. The exclusive
// lower tuple and inclusive prefix upper bound form a range on the scoped
// index, including when the cursor has exhausted the connection. Ordering by
// parent ID alone lets PostgreSQL choose the global parent primary key there.
const observeConnectionDeletionBulkSQL = `WITH readiness AS MATERIALIZED (
 SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_index i
 JOIN pg_catalog.pg_class k ON k.oid=i.indexrelid
 JOIN pg_catalog.pg_am m ON m.oid=k.relam AND m.amname='btree'
 WHERE i.indexrelid=pg_catalog.to_regclass('scim.` + connectionDeletionBulkInventoryIndex + `')
 AND i.indrelid='scim.bulk_requests'::regclass AND i.indisvalid AND i.indisready
 AND i.indnkeyatts=5 AND i.indnatts=5 AND i.indpred IS NULL AND i.indexprs IS NULL
 AND ARRAY[pg_catalog.pg_get_indexdef(i.indexrelid,1,true),pg_catalog.pg_get_indexdef(i.indexrelid,2,true),
           pg_catalog.pg_get_indexdef(i.indexrelid,3,true),pg_catalog.pg_get_indexdef(i.indexrelid,4,true),pg_catalog.pg_get_indexdef(i.indexrelid,5,true)]
     = ARRAY['tenant_id','organization_id','provider_id','connection_id','parent_id']) AS usable
), admitted AS MATERIALIZED (
 SELECT d.tenant_id,d.organization_id,d.provider_id,d.connection_id,d.command_id
 FROM readiness r CROSS JOIN scim.connection_delete_cascades d
 JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE r.usable AND d.tenant_id=$1 AND d.organization_id=$2 AND d.provider_id=$3 AND d.connection_id=$4
 AND d.cascade_id=$5 AND d.generation=$6::numeric AND d.aggregate_version=$7::numeric
 AND d.trigger_event_id=$8 AND d.trigger_schema_version=1 AND d.state='pending'
 AND c.state='deletion-pending' AND c.version=d.aggregate_version AND c.command_id=d.command_id
), parents AS MATERIALIZED (
 SELECT p.parent_id,p.child_count FROM admitted a CROSS JOIN LATERAL (
  SELECT b.parent_id,b.child_count FROM scim.bulk_requests b
  WHERE (b.tenant_id,b.organization_id,b.provider_id,b.connection_id,b.parent_id)
        > (a.tenant_id,a.organization_id,a.provider_id,a.connection_id,$9)
  AND (b.tenant_id,b.organization_id,b.provider_id,b.connection_id)
        <= (a.tenant_id,a.organization_id,a.provider_id,a.connection_id)
  ORDER BY b.tenant_id,b.organization_id,b.provider_id,b.connection_id,b.parent_id LIMIT $10
 ) p
)
SELECT r.usable,a.command_id IS NOT NULL,p.parent_id,COALESCE(p.child_count,0),COALESCE(k.observed,0),COALESCE(k.terminal,0),
 COALESCE(k.first=0 AND k.last=p.child_count-1,false)
FROM readiness r LEFT JOIN admitted a ON true LEFT JOIN parents p ON true
LEFT JOIN LATERAL (
 SELECT count(*) AS observed,count(*) FILTER(WHERE status IN ('succeeded','failed','skipped')) AS terminal,
        min(ordinal) AS first,max(ordinal) AS last
 FROM scim.bulk_children WHERE parent_id=p.parent_id
) k ON p.parent_id IS NOT NULL ORDER BY p.parent_id`
