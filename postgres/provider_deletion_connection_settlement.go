package scimpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"math"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// SSOProviderConnectionSettlementScope binds one admitted deletion, expected
// durable revision, and page size. The provider deletion owner authorizes the
// operator and current generation before any read or Work in this scope.
type SSOProviderConnectionSettlementScope struct {
	Inventory        SSOProviderConnectionInventoryScope
	CascadeID        identity.CascadeID
	Generation       uint64
	ExpectedRevision uint64
	Limit            uint16
}

func (s SSOProviderConnectionSettlementScope) valid() bool {
	_, err := identity.ParseCascadeID(string(s.CascadeID))
	return err == nil && s.Inventory.valid() && s.Generation > 0 && s.ExpectedRevision <= math.MaxInt64 && s.Limit > 0 && s.Limit <= 64
}

func (s SSOProviderConnectionSettlementScope) args() []any {
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(s.CascadeID))
	return []any{string(s.Inventory.TenantID), string(s.Inventory.OrganizationID), string(s.Inventory.ProviderID), raw, strconv.FormatUint(s.Generation, 10)}
}

// SSOProviderConnectionSettlementProgress is a committed local cursor. A zero
// value is the initial position. Exhausted covers this SCIM connection set;
// it does not itself acknowledge or finish the provider deletion.
type SSOProviderConnectionSettlementProgress struct {
	Revision     uint64
	After        string
	SettledCount uint64
	Exhausted    bool
	CommandID    identity.CommandID
}

// SSOProviderConnectionSettlementObservation is a detached plan for the next
// page. Targets are ordered and credential-free. Mutation must recheck the
// progress and each advanced target inside the original authorized Work.
type SSOProviderConnectionSettlementObservation struct {
	Progress SSOProviderConnectionSettlementProgress
	Targets  []SSOProviderConnectionInventoryTarget
}

// ObserveSSOProviderConnectionSettlement reads the next page after the durable
// cursor, never a caller-supplied cursor. Install both the admission fence and
// settlement migrations before use. The caller must authorize the exact SSO
// provider deletion first. A stale revision returns only the observed progress
// with a conflict; an absent admission guard returns no progress or targets.
func (s *ManagedConnectionService) ObserveSSOProviderConnectionSettlement(ctx context.Context, scope SSOProviderConnectionSettlementScope) (SSOProviderConnectionSettlementObservation, error) {
	var zero SSOProviderConnectionSettlementObservation
	if ctx == nil || s == nil || s.pool == nil || !scope.valid() {
		return zero, ErrInvalidConfiguration
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	pool := s.pool.Raw()
	args := scope.args()
	if err := readSSOProviderSettlementFence(pool.QueryRow(ctx, ssoProviderSettlementFenceSQL, args[:4]...)); err != nil {
		return zero, err
	}
	progress, err := readSSOProviderSettlementProgress(pool.QueryRow(ctx, ssoProviderSettlementLatestSQL, args...))
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return zero, identity.UnavailableError{}
	}
	out := SSOProviderConnectionSettlementObservation{Progress: progress}
	if progress.Revision != scope.ExpectedRevision {
		return out, identity.ConflictError{}
	}
	if progress.Exhausted {
		return out, nil
	}
	rows, err := pool.Query(ctx, listSSOProviderConnectionInventorySQL, args[0], args[1], args[2], progress.After, int64(scope.Limit))
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	out.Targets, err = readSSOProviderConnectionInventoryRows(ctx, rows, progress.After, scope.Limit)
	if err != nil {
		return zero, err
	}
	return out, nil
}

type settlementRow interface{ Scan(...any) error }

func readSSOProviderSettlementFence(row settlementRow) error {
	var tombstoned, fenced bool
	if err := row.Scan(&tombstoned, &fenced); err != nil {
		return identity.UnavailableError{}
	}
	if !tombstoned {
		return identity.ForbiddenError{}
	}
	if !fenced {
		return identity.UnavailableError{}
	}
	return nil
}

func readSSOProviderSettlementProgress(row settlementRow) (SSOProviderConnectionSettlementProgress, error) {
	var zero SSOProviderConnectionSettlementProgress
	var revision, count int64
	var after, command string
	var exhausted bool
	if err := row.Scan(&revision, &after, &count, &exhausted, &command); err != nil {
		return zero, err
	}
	id, err := identity.ParseCommandID(command)
	if err != nil || revision <= 0 || count < 0 || (count == 0 && (after != "" || !exhausted)) || (count > 0 && !configuredID(after)) {
		return zero, identity.UnavailableError{}
	}
	return SSOProviderConnectionSettlementProgress{Revision: uint64(revision), After: after, SettledCount: uint64(count), Exhausted: exhausted, CommandID: id}, nil
}

func settledSSOProviderConnectionPrefix(before SSOProviderConnectionSettlementProgress, targets []SSOProviderConnectionInventoryTarget, limit uint16, command identity.CommandID) (SSOProviderConnectionSettlementProgress, error) {
	var zero SSOProviderConnectionSettlementProgress
	if before.Exhausted || before.Revision >= math.MaxInt64 || before.SettledCount > math.MaxInt64 || limit == 0 || len(targets) > int(limit) {
		return zero, identity.ConflictError{}
	}
	after := before
	retired := 0
	for _, target := range targets {
		if target.Active {
			break
		}
		if after.SettledCount == math.MaxInt64 {
			return zero, identity.ConflictError{}
		}
		after.After = target.ConnectionID
		after.SettledCount++
		retired++
	}
	after.Exhausted = retired == len(targets) && len(targets) < int(limit)
	if retired == 0 && !after.Exhausted {
		return zero, identity.ConflictError{}
	}
	after.Revision++
	after.CommandID = command
	return after, nil
}

// A tombstone stabilizes the provider only together with the native insertion
// fence. Catalog facts are a schema precondition, not proof of settled rows.
const ssoProviderSettlementFenceSQL = `SELECT
 EXISTS (SELECT FROM organization.provider_role_sources
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND NOT active AND deletion_cascade_id=$4),
 EXISTS (SELECT FROM pg_catalog.pg_trigger
 WHERE tgrelid=pg_catalog.to_regclass('scim.connections')
  AND tgname='scim_provider_connection_admission_fence' AND NOT tgisinternal
  AND tgenabled IN ('O','A') AND tgtype=7 AND tgqual IS NULL
  AND tgfoid=pg_catalog.to_regprocedure('scim.require_provider_admitting_connections()'))`

const ssoProviderSettlementLatestSQL = `SELECT revision,after_connection_id,settled_count,exhausted,command_id
 FROM scim.sso_provider_connection_settlement
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND cascade_id=$4 AND generation=$5::numeric
 ORDER BY revision DESC LIMIT 1`
