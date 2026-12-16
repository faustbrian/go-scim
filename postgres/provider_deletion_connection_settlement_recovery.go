package scimpostgres

import (
	"context"
	"errors"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// ObserveSSOProviderConnectionSettlementResult returns one original committed
// progress record, even after a later batch advances the cursor. The caller
// must authorize the exact SSO deletion and establish the native command's
// committed result before using this read. No row is not proof of noncommit.
func (s *ManagedConnectionService) ObserveSSOProviderConnectionSettlementResult(ctx context.Context, scope SSOProviderConnectionSettlementScope,
	command identity.CommandID) (SSOProviderConnectionSettlementProgress, error) {
	var zero SSOProviderConnectionSettlementProgress
	if ctx == nil || s == nil || s.pool == nil || scope.Transition() == (kernel.LifecyclePlan{}) {
		return zero, ErrInvalidConfiguration
	}
	if _, err := identity.ParseCommandID(string(command)); err != nil {
		return zero, ErrInvalidConfiguration
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	pool := s.pool.Raw()
	args := scope.args()
	if err := readSSOProviderSettlementFence(pool.QueryRow(ctx, ssoProviderSettlementFenceSQL, args[:4]...)); err != nil {
		return zero, err
	}
	next, err := bigintArgument(scope.ExpectedRevision + 1)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	progress, err := readSSOProviderSettlementProgress(pool.QueryRow(ctx, ssoProviderSettlementOriginalSQL,
		append(args, next, string(command))...))
	if err != nil || progress.CommandID != command || progress.Revision != scope.ExpectedRevision+1 {
		return zero, identity.UnavailableError{}
	}
	return progress, nil
}

// RecoverSSOProviderConnectionSettlement supplies evidence from the original
// command's scope during the SSO owner's native recovery callback. An exact
// retained revision proves the participant's commit. Absent evidence proves
// noncommit only while the original protected cursor is unchanged and no row
// in another scope uses the command. Otherwise recovery remains unknown.
func (s *ManagedConnectionService) RecoverSSOProviderConnectionSettlement(ctx context.Context, w kernel.RecoveryWork,
	owner kernel.FeatureExecutionContributor, scope SSOProviderConnectionSettlementScope) (kernel.RecoveryStatus, error) {
	if ctx == nil || s == nil || s.pool == nil || scope.Transition() == (kernel.LifecyclePlan{}) {
		return kernel.RecoveryUnknown, ErrInvalidConfiguration
	}
	binding, feature, lifecycle, err := w.FeatureScope(owner)
	if err != nil || binding.TenantID != scope.Inventory.TenantID || binding.RecordID != scope.RecordID() ||
		binding.ActorKind != authorization.SubjectUser || binding.UserID == "" || binding.ActorID != identity.ActorID(binding.UserID) ||
		feature.Contributor != SSOProviderConnectionSettlementDescriptor() || feature.Operation != SSOProviderConnectionSettlementOperation() || lifecycle != scope.Transition() {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	args := scope.args()
	rows, err := w.Query(ctx, ssoProviderSettlementFenceSQL, args[:4]...)
	if err := readSingleSSOProviderSettlementRow(rows, err, readSSOProviderSettlementFence); err != nil {
		return kernel.RecoveryUnknown, err
	}
	expected, err := bigintArgument(scope.ExpectedRevision)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	next, err := bigintArgument(scope.ExpectedRevision + 1)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	rows, err = w.Query(ctx, ssoProviderSettlementOriginalSQL, append(args, next, string(binding.CommandID))...)
	err = readSingleSSOProviderSettlementRow(rows, err, func(row settlementRow) error {
		progress, err := readSSOProviderSettlementProgress(row)
		if err != nil || progress.CommandID != binding.CommandID || progress.Revision != scope.ExpectedRevision+1 {
			return identity.UnavailableError{}
		}
		return nil
	})
	if err == nil {
		return kernel.RecoveryCommitted, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return kernel.RecoveryUnknown, err
	}
	rows, err = w.Query(ctx, ssoProviderSettlementUnchangedSQL, append(args, expected, string(binding.CommandID))...)
	var unchanged bool
	err = readSingleSSOProviderSettlementRow(rows, err, func(row settlementRow) error { return row.Scan(&unchanged) })
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if unchanged {
		return kernel.RecoveryNotCommitted, nil
	}
	return kernel.RecoveryUnknown, nil
}

const ssoProviderSettlementOriginalSQL = `SELECT revision,after_connection_id,settled_count,exhausted,command_id
 FROM scim.sso_provider_connection_settlement
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND cascade_id=$4 AND generation=$5::numeric
 AND revision=$6 AND command_id=$7`

const ssoProviderSettlementUnchangedSQL = `SELECT NOT EXISTS(SELECT FROM scim.sso_provider_connection_settlement WHERE command_id=$7)
 AND COALESCE((SELECT revision=$6 AND NOT exhausted FROM scim.sso_provider_connection_settlement
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND cascade_id=$4 AND generation=$5::numeric
 ORDER BY revision DESC LIMIT 1),$6=0)`
