package scimpostgres

import (
	"context"
	"reflect"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
)

// PendingDeletionFields binds the original managed deletion to the registered
// SSO cleanup or acknowledgement command. It only constructs command input; it
// does not read SCIM history, authorize the caller, or prove deletion admission.
func (s *ManagedDirectoryStartSource) PendingDeletionFields(scope ConnectionDeletionBulkScope) ([]identity.FeatureField, error) {
	if s == nil || s.owner == nil || !scope.valid() {
		return nil, identity.ForbiddenError{}
	}
	c := scope.Connection
	want := scim.Scope{TenantID: c.TenantID, OrganizationID: c.OrganizationID,
		ProviderID: string(c.ProviderID), ConnectionID: string(c.ProviderConnectionID)}
	if s.scope != want {
		return nil, identity.ForbiddenError{}
	}
	return scope.featureFields(), nil
}

// ObservePendingDeletion reads one primary snapshot of the exact selected
// source and original pending managed deletion, including its SSO consumer-v1
// manifest, generation, aggregate version and trigger binding. It takes no row
// locks. Missing, changed or unsupported admission is ForbiddenError; storage
// failures are UnavailableError, and cancellation is returned to the caller.
// The trusted SSO composition owner must separately authorize the current human
// around its directory status read. Never expose this as an unauthenticated
// handler or use success as provisioning authority, an acknowledgement, closure,
// or detached durable proof. A later mutation still needs RequirePendingDeletion.
func (s *ManagedDirectoryStartSource) ObservePendingDeletion(ctx context.Context, scope ConnectionDeletionBulkScope) error {
	if _, err := s.PendingDeletionFields(scope); err != nil {
		return err
	}
	if ctx == nil || s.owner.pool == nil {
		return ErrInvalidConfiguration
	}
	ctx, cancel := context.WithTimeout(ctx, s.owner.config.MaximumDuration)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	rows, err := s.owner.pool.Raw().Query(ctx, directorySyncObservePendingDeletionSQL, scope.args()...)
	err = readSingleSSOProviderSettlementRow(rows, err, func(row settlementRow) error {
		var admitted bool
		if err := row.Scan(&admitted); err != nil {
			return err
		}
		if !admitted {
			return identity.UnavailableError{}
		}
		return nil
	})
	if err != nil {
		return managedConnectionReadError(ctx, err)
	}
	return ctx.Err()
}

// RequirePendingDeletion locks the exact pending deletion inside the registered
// SSO generation cleanup Work. Its owner must separately authorize the current
// administrator, bind the generation, and propagate rejection from both Apply
// and CheckFeatureCommit. Acquire the SCIM lock before locking the generation.
// This guard grants no provisioning authority, settles no original work, and
// returns no detached evidence usable as a consumer acknowledgement.
func (s *ManagedDirectoryStartSource) RequirePendingDeletion(ctx context.Context, w kernel.Work,
	owner kernel.FeatureExecutionContributor, command identity.Command, scope ConnectionDeletionBulkScope) error {
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	if _, ok := owner.(kernel.FeatureCommitContributor); !ok {
		return identity.ForbiddenError{}
	}
	fields, err := s.PendingDeletionFields(scope)
	if err != nil {
		return err
	}
	if !matchesDirectoryPendingDeletionCommand(w, owner, command, scope, fields) {
		return identity.ForbiddenError{}
	}
	return s.requirePendingDeletion(ctx, w, scope)
}

func (s *ManagedDirectoryStartSource) requirePendingDeletion(ctx context.Context, w kernel.Work, scope ConnectionDeletionBulkScope) error {
	ctx, cancel := context.WithTimeout(ctx, s.owner.config.MaximumDuration)
	defer cancel()
	rows, err := w.Query(ctx, directorySyncPendingDeletionSQL, scope.args()...)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.ForbiddenError{}
	}
	var admitted bool
	if err := rows.Scan(&admitted); err != nil {
		return err
	}
	if !admitted || rows.Next() {
		return identity.UnavailableError{}
	}
	return rows.Err()
}

func matchesDirectoryPendingDeletionCommand(w kernel.Work, owner kernel.FeatureExecutionContributor,
	command identity.Command, scope ConnectionDeletionBulkScope, fields []identity.FeatureField) bool {
	binding, registration, transition, err := w.FeatureScope(owner)
	spec, present := command.Feature()
	if err != nil || !present || spec.Binding != binding || spec.Operation != registration.Operation {
		return false
	}
	want := kernel.FeatureRegistration{
		Contributor: kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.directory-sync-scim-deletion", Version: 1},
		Operation: identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.directory-sync-scim-deletion",
			SchemaID: "sso-directory-sync-scim-deletion-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
			SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential},
	}
	if registration != want || transition.EventType != "sso.directory_sync.scim_deletion_reconciled.v1" ||
		transition.EventIndex != 0 || transition.BeforeVersion == 0 || transition.AfterVersion <= transition.BeforeVersion ||
		transition.AfterVersion-transition.BeforeVersion != 1 {
		return false
	}
	if binding.TenantID != scope.Connection.TenantID || binding.ActorKind != authorization.SubjectUser ||
		binding.UserID == "" || binding.ActorID != identity.ActorID(binding.UserID) {
		return false
	}
	if _, err := identity.ParseCommandID(binding.RecordID); err != nil {
		return false
	}
	// An SSO command can carry additional generation-specific inputs. These
	// source fields are reserved and must equal the same typed admission.
	for _, expected := range fields {
		found := false
		for _, field := range spec.Fields {
			if field.Name == expected.Name {
				found = reflect.DeepEqual(field.Value, expected.Value)
				break // FeatureCommand rejects duplicate field names.
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// Retain the same connection fence as provisioning and require the installed
// SSO consumer contract; an unrelated or future manifest is not evidence.
const directorySyncPendingDeletionTargetSQL = connectionDeletionBulkProgressTargetSQL + `
 AND d.manifest_version='identity-lifecycle-consumers-v1' AND d.required_consumers->'sso'='1'::jsonb`

const directorySyncObservePendingDeletionSQL = directorySyncPendingDeletionTargetSQL + `) SELECT true FROM target`

const directorySyncPendingDeletionSQL = directorySyncPendingDeletionTargetSQL + `
 FOR UPDATE OF c FOR SHARE OF d) SELECT true FROM target`
