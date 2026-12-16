package scimpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"reflect"
	"strconv"
	"strings"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
)

// SSOProviderConnectionSettlementOperation identifies the native SSO action
// that advances the SCIM-owned progress stream for one admitted cascade.
func SSOProviderConnectionSettlementOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.scim-inventory-settle",
		SchemaID: "sso-provider-deletion-scim-inventory-settle-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential}
}

// SSOProviderConnectionSettlementDescriptor identifies the native owner of
// the initial and final current provider deletion policy checks.
func SSOProviderConnectionSettlementDescriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-scim-inventory-settlement", Version: 1}
}

// RecordID identifies the SCIM progress transition stream. A new audited
// generation can start at revision zero without reusing an earlier subject's
// lifecycle versions. It returns an empty string for invalid scope.
func (s SSOProviderConnectionSettlementScope) RecordID() string {
	if !s.valid() {
		return ""
	}
	input := strings.Join([]string{"scim-sso-settlement-record-v1", string(s.Inventory.TenantID),
		string(s.Inventory.OrganizationID), string(s.Inventory.ProviderID), string(s.CascadeID), strconv.FormatUint(s.Generation, 10)}, "\x00")
	digest := sha256.Sum256([]byte(input))
	return hex.EncodeToString(digest[:])
}

// Transition returns the native settlement revision transition. It is not a
// transition of the provider or its consumer state.
func (s SSOProviderConnectionSettlementScope) Transition() kernel.LifecyclePlan {
	if !s.valid() || s.ExpectedRevision >= math.MaxInt64 {
		return kernel.LifecyclePlan{}
	}
	return kernel.LifecyclePlan{EventType: "scim.provider_connection_settlement.progressed.v1",
		BeforeVersion: s.ExpectedRevision, AfterVersion: s.ExpectedRevision + 1}
}

// Fields binds the full deletion scope, page ceiling, and expected cursor
// revision to the original command. No caller-supplied cursor is accepted.
func (s SSOProviderConnectionSettlementScope) Fields() ([]identity.FeatureField, error) {
	if s.Transition() == (kernel.LifecyclePlan{}) {
		return nil, ErrInvalidConfiguration
	}
	return []identity.FeatureField{
		{Name: "provider.scim-settlement-tenant", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.Inventory.TenantID)}},
		{Name: "provider.organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.Inventory.OrganizationID)}},
		{Name: "provider.id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.Inventory.ProviderID)}},
		{Name: "provider.deletion-cascade", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.CascadeID)}},
		{Name: "provider.deletion-generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.Generation}},
		{Name: "provider.scim-settlement-revision", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.ExpectedRevision}},
		{Name: "provider.scim-settlement-limit", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(s.Limit)}},
	}, nil
}

// AdvanceSSOProviderConnectionSettlement appends only the proved contiguous
// retired prefix from the current stored cursor. Active configured and managed
// rows both stop progress. The SSO owner must lock and authorize its exact
// pending consumer before lending Work and call the final check before commit.
// This method neither retires a connection nor acknowledges the consumer.
func (s *ManagedConnectionService) AdvanceSSOProviderConnectionSettlement(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor,
	command identity.Command, scope SSOProviderConnectionSettlementScope, current organization.CredentialAuthorityObservation) (SSOProviderConnectionSettlementProgress, error) {
	var zero SSOProviderConnectionSettlementProgress
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	binding, err := s.requireSSOProviderSettlementAuthority(ctx, w, owner, command, scope, current)
	if err != nil {
		return zero, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	args := scope.args()
	before, err := querySSOProviderSettlementProgress(ctx, w, ssoProviderSettlementLatestSQL, args)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return zero, err
	}
	if before.Revision != scope.ExpectedRevision || before.Exhausted {
		return zero, identity.ConflictError{}
	}
	rows, err := w.Query(ctx, listSSOProviderConnectionInventorySQL, args[0], args[1], args[2], before.After, int64(scope.Limit))
	if err != nil {
		return zero, err
	}
	targets, err := readSSOProviderConnectionInventoryRows(ctx, rows, before.After, scope.Limit)
	if err != nil {
		return zero, err
	}
	after, err := settledSSOProviderConnectionPrefix(before, targets, scope.Limit, binding.CommandID)
	if err != nil {
		return zero, err
	}
	beforeRevision, err := bigintArgument(before.Revision)
	if err != nil {
		return zero, err
	}
	afterRevision, err := bigintArgument(after.Revision)
	if err != nil {
		return zero, err
	}
	settled, err := bigintArgument(after.SettledCount)
	if err != nil {
		return zero, err
	}
	count, err := w.Exec(ctx, insertSSOProviderSettlementProgressSQL, append(args, beforeRevision, afterRevision,
		after.After, settled, after.Exhausted, string(after.CommandID))...)
	if err != nil {
		return zero, err
	}
	if count != 1 {
		return zero, identity.ConflictError{}
	}
	return after, nil
}

// RequireSSOProviderConnectionSettlement checks the same authority and exact
// inserted successor in the final Work. A different command's progress is not
// proof that this command committed.
func (s *ManagedConnectionService) RequireSSOProviderConnectionSettlement(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor,
	command identity.Command, scope SSOProviderConnectionSettlementScope, current organization.CredentialAuthorityObservation, after SSOProviderConnectionSettlementProgress) error {
	binding, err := s.requireSSOProviderSettlementAuthority(ctx, w, owner, command, scope, current)
	if err != nil {
		return err
	}
	if after.CommandID != binding.CommandID || after.Revision != scope.ExpectedRevision+1 {
		return identity.ForbiddenError{}
	}
	stored, err := querySSOProviderSettlementProgress(ctx, w, ssoProviderSettlementLatestSQL, scope.args())
	if err != nil {
		return err
	}
	if stored != after {
		return identity.ConflictError{}
	}
	return nil
}

func (s *ManagedConnectionService) requireSSOProviderSettlementAuthority(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor,
	command identity.Command, scope SSOProviderConnectionSettlementScope, current organization.CredentialAuthorityObservation) (identity.CommandBinding, error) {
	var zero identity.CommandBinding
	if ctx == nil || s == nil || s.pool == nil || s.organizations == nil || !scope.valid() {
		return zero, ErrInvalidConfiguration
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	binding, registered, transition, err := w.FeatureScope(owner)
	spec, present := command.Feature()
	if err != nil || !present || spec.Binding != binding || registered.Contributor != SSOProviderConnectionSettlementDescriptor() ||
		registered.Operation != SSOProviderConnectionSettlementOperation() || spec.Operation != registered.Operation || transition != scope.Transition() ||
		binding.TenantID != scope.Inventory.TenantID || binding.RecordID != scope.RecordID() || binding.ActorKind != authorization.SubjectUser ||
		binding.UserID == "" || binding.ActorID != identity.ActorID(binding.UserID) || current.TenantID != scope.Inventory.TenantID ||
		current.OrganizationID != scope.Inventory.OrganizationID || current.Actor.UserID != binding.UserID || !matchesSSOProviderSettlementFields(scope, spec.Fields) {
		return zero, identity.ForbiddenError{}
	}
	if _, ok := owner.(kernel.FeatureCommitContributor); !ok {
		return zero, identity.ForbiddenError{}
	}
	if err := s.organizations.RequireCredentialAuthority(ctx, w, owner, current); err != nil {
		return zero, err
	}
	rows, err := w.Query(ctx, ssoProviderSettlementFenceSQL, scope.args()[:4]...)
	if err := readSingleSSOProviderSettlementRow(rows, err, readSSOProviderSettlementFence); err != nil {
		return zero, err
	}
	return binding, nil
}

func matchesSSOProviderSettlementFields(scope SSOProviderConnectionSettlementScope, fields []identity.FeatureField) bool {
	want, err := scope.Fields()
	if err != nil {
		return false
	}
	for _, expected := range want {
		found := false
		for _, actual := range fields {
			if actual.Name != expected.Name {
				continue
			}
			if found || !reflect.DeepEqual(actual.Value, expected.Value) {
				return false
			}
			found = true
		}
		if !found {
			return false
		}
	}
	return true
}

func querySSOProviderSettlementProgress(ctx context.Context, w kernel.Work, query string, args []any) (SSOProviderConnectionSettlementProgress, error) {
	rows, err := w.Query(ctx, query, args...)
	var out SSOProviderConnectionSettlementProgress
	err = readSingleSSOProviderSettlementRow(rows, err, func(row settlementRow) error {
		var scanErr error
		out, scanErr = readSSOProviderSettlementProgress(row)
		return scanErr
	})
	if err != nil {
		return SSOProviderConnectionSettlementProgress{}, err
	}
	return out, nil
}

func readSingleSSOProviderSettlementRow(rows connectionInventoryRows, err error, scan func(settlementRow) error) error {
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return pgx.ErrNoRows
	}
	if err := scan(rows); err != nil {
		return err
	}
	if rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	return nil
}

const insertSSOProviderSettlementProgressSQL = `INSERT INTO scim.sso_provider_connection_settlement
 (tenant_id,organization_id,provider_id,cascade_id,generation,revision,after_connection_id,settled_count,exhausted,command_id)
 SELECT $1,$2,$3,$4,$5::numeric,$7,$8,$9,$10,$11
 WHERE COALESCE((SELECT revision FROM scim.sso_provider_connection_settlement
  WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND cascade_id=$4 AND generation=$5::numeric
  ORDER BY revision DESC LIMIT 1),0)=$6
 ON CONFLICT DO NOTHING`
