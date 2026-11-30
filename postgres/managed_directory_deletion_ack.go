package scimpostgres

import (
	"context"
	"reflect"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RequirePendingDeletionForAcknowledgement locks the original pending managed
// deletion inside the registered SSO standalone acknowledgement Work. The SSO
// owner must independently recheck current human authorization and propagate
// rejection from both ApplyFeature and CheckFeatureCommit. Acquire this SCIM
// fence before SSO-owned locks. The exact V1 acknowledgement command carries
// only PendingDeletionFields and uses the provider connection as its record.
// Success proves only SCIM admission: it supplies no signed proof, provisioning
// permission, acknowledgement mutation, or cascade closure.
func (s *ManagedDirectoryStartSource) RequirePendingDeletionForAcknowledgement(ctx context.Context, w kernel.Work,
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
	if !matchesDirectoryPendingDeletionAcknowledgementCommand(w, owner, command, scope, fields) {
		return identity.ForbiddenError{}
	}
	return s.requirePendingDeletion(ctx, w, scope)
}

func matchesDirectoryPendingDeletionAcknowledgementCommand(w kernel.Work, owner kernel.FeatureExecutionContributor,
	command identity.Command, scope ConnectionDeletionBulkScope, fields []identity.FeatureField) bool {
	binding, registration, transition, err := w.FeatureScope(owner)
	spec, present := command.Feature()
	if err != nil || !present || spec.Binding != binding || spec.Operation != registration.Operation {
		return false
	}
	want := kernel.FeatureRegistration{
		Contributor: kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.directory-sync-scim-deletion-acknowledge", Version: 1},
		Operation: identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.directory-sync-scim-deletion-acknowledge",
			SchemaID: "sso-directory-sync-scim-deletion-ack-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
			SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential},
	}
	if registration != want || transition.EventType != "sso.directory_sync.scim_deletion_acknowledged.v1" ||
		transition.EventIndex != 0 || transition.BeforeVersion != 0 || transition.AfterVersion != 1 {
		return false
	}
	if binding.TenantID != scope.Connection.TenantID || binding.RecordID != string(scope.Connection.ProviderConnectionID) ||
		binding.ActorKind != authorization.SubjectUser || binding.UserID == "" || binding.ActorID != identity.ActorID(binding.UserID) {
		return false
	}
	// Unlike generation cleanup, this V1 profile has no additional command inputs.
	if len(spec.Fields) != len(fields) {
		return false
	}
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
