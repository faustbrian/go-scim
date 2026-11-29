package scimpostgres

import (
	"context"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

// SSOProviderConnectionInventoryScope names one exact provider in its owning
// tenant and organization. It is identity, not operator or cascade authority.
type SSOProviderConnectionInventoryScope struct {
	// TenantID identifies the owner tenant.
	TenantID identity.TenantID
	// OrganizationID identifies the owner organization.
	OrganizationID organization.ID
	// ProviderID identifies that organization's exact enterprise provider.
	ProviderID scim.ProviderID
}

func (s SSOProviderConnectionInventoryScope) valid() bool {
	return configuredID(string(s.TenantID)) && configuredID(string(s.OrganizationID)) && configuredID(string(s.ProviderID))
}

// SSOProviderConnectionInventoryTarget identifies one retained connection
// without its credential or configuration material.
type SSOProviderConnectionInventoryTarget struct {
	// ConnectionID is the retained connection ID. Legacy configured IDs need
	// not use the canonical managed format.
	ConnectionID string
	// Version is the observed version; mutations must recheck it.
	Version uint64
	// Active means the connection still requires a local disposition. It is
	// not bearer liveness: a pending SCIM deletion is unresolved too.
	Active bool
	// Managed is false for a configured connection that this retirement
	// adapter cannot mutate. It is not an absence indication.
	Managed bool
}

// ListSSOProviderConnectionInventory returns at most limit (1 to 64) retained
// exact provider connections, ordered by connection ID strictly after the
// supplied ID. An empty after starts at the beginning. The caller must first
// authorize and bind the original provider deletion and select the fence.
//
// The stable keyset includes inactive history at the same addresses. This
// bounds each read even immediately after retirement, before vacuum.
// Retire exact active managed versions and retain unsupported active targets
// as pending. An empty page says nothing about skipped or earlier pages; no
// detached read authorizes cascade finalization.
func (s *ManagedConnectionService) ListSSOProviderConnectionInventory(ctx context.Context, scope SSOProviderConnectionInventoryScope, after string, limit uint16) ([]SSOProviderConnectionInventoryTarget, error) {
	if s == nil || s.pool == nil || s.organizations == nil || ctx == nil || s.writer == nil || !s.writer().fenceSSOProviderDeletion {
		return nil, ErrInvalidConfiguration
	}
	if !scope.valid() || (after != "" && !configuredID(after)) || limit == 0 || limit > 64 {
		return nil, identity.InvalidInputError{Field: "scim_connection_inventory"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	deleted, err := s.organizations.HasSSOProviderDeletion(ctx, scope.TenantID, scope.OrganizationID, organization.ID(scope.ProviderID))
	if err != nil || !deleted {
		return nil, identity.ForbiddenError{}
	}
	rows, err := s.pool.Raw().Query(ctx, listSSOProviderConnectionInventorySQL,
		string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID), after, int64(limit))
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return readSSOProviderConnectionInventoryRows(ctx, rows, after, limit)
}

type connectionInventoryRows interface {
	Next() bool
	Scan(...any) error
	Close()
	Err() error
}

func readSSOProviderConnectionInventoryRows(ctx context.Context, rows connectionInventoryRows, after string, limit uint16) ([]SSOProviderConnectionInventoryTarget, error) {
	defer rows.Close()

	targets := make([]SSOProviderConnectionInventoryTarget, 0, limit)
	for rows.Next() {
		var target SSOProviderConnectionInventoryTarget
		var version, state string
		if err := rows.Scan(&target.ConnectionID, &version, &state, &target.Managed); err != nil {
			return nil, identity.UnavailableError{}
		}
		if !configuredID(target.ConnectionID) || len(targets) == int(limit) || target.ConnectionID <= after {
			return nil, identity.UnavailableError{}
		}
		if target.Managed {
			if _, err := scim.ParseConnectionID(target.ConnectionID); err != nil {
				return nil, identity.UnavailableError{}
			}
		}
		parsed, err := strconv.ParseUint(version, 10, 64)
		target.Version = parsed
		if err != nil || target.Version == 0 || strconv.FormatUint(target.Version, 10) != version {
			return nil, identity.UnavailableError{}
		}
		switch state {
		case "active", "deletion-pending":
			// Hold the settlement cursor here even though SCIM already denies
			// provisioning; this inventory cannot acknowledge another cascade.
			target.Active = true
		case "revoked", "deleted":
		default:
			return nil, identity.UnavailableError{}
		}
		targets = append(targets, target)
		after = target.ConnectionID
	}
	if rows.Err() != nil || ctx.Err() != nil {
		return nil, identity.UnavailableError{}
	}
	return targets, nil
}

// Bound the source before classifying managed identity or interpreting state.
// Neither retired history nor configured connections may be silently skipped.
const listSSOProviderConnectionInventorySQL = `SELECT c.connection_id,c.version::text,c.state,m.present IS TRUE
FROM (SELECT connection_id,version,state FROM scim.connections
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id>$4
 ORDER BY connection_id LIMIT $5) c
LEFT JOIN LATERAL (SELECT TRUE AS present FROM scim.managed_connections
 WHERE tenant_id=$1 AND connection_id=c.connection_id AND organization_id=$2 AND provider_id=$3
 LIMIT 1) m ON TRUE ORDER BY c.connection_id`
