package scimpostgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
)

// RequireDirectorySyncStartSource fences the original configured SCIM source
// inside the exact human-admin SSO Start command. The native Start owner must
// independently authorize the administrator, bind the same source observation
// before reserving Work, and propagate failures in both Apply and its commit
// check. The source and its provisioning actor are not the human Start actor.
// This guard never creates a generation or renews the retained observation.
func (s *GroupsService) RequireDirectorySyncStartSource(ctx context.Context, w kernel.Work,
	owner kernel.FeatureExecutionContributor, command identity.Command, observation DirectorySourceObservation) error {
	var native *Service
	if s != nil {
		native = s.native
	}
	return native.requireDirectorySyncStartSource(ctx, w, owner, command, observation)
}

func (native *Service) requireDirectorySyncStartSource(ctx context.Context, w kernel.Work,
	owner kernel.FeatureExecutionContributor, command identity.Command, observation DirectorySourceObservation) error {
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	if native == nil || native.config == nil || observation.source != native {
		return identity.ForbiddenError{}
	}
	binding, registration, transition, err := w.FeatureScope(owner)
	spec, ok := command.Feature()
	expected := kernel.FeatureRegistration{
		Contributor: kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.directory-sync-start", Version: 1},
		Operation: identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.directory-sync-start",
			SchemaID: "sso-directory-sync-start-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	}
	if err != nil || !ok || spec.Binding != binding || spec.Operation != expected.Operation || registration != expected ||
		transition != (kernel.LifecyclePlan{EventType: "sso.directory_sync.started.v1", AfterVersion: 1}) ||
		binding.ActorKind != authorization.SubjectUser || binding.UserID == "" || binding.ActorID != identity.ActorID(binding.UserID) ||
		binding.RecordID != string(binding.CommandID) {
		return identity.ForbiddenError{}
	}
	bindings, err := observation.bindings(ctx)
	if err != nil || binding.TenantID != bindings.Scope.TenantID || !matchesDirectorySyncStartSource(spec.Fields, bindings.Scope) {
		return identity.ForbiddenError{}
	}
	if err := observation.requireCommandField(ctx, spec.Fields); err != nil {
		return err
	}
	return native.requireObservedDirectorySource(ctx, w, owner, observation, bindings)
}

func matchesDirectorySyncStartSource(fields []identity.FeatureField, scope scim.Scope) bool {
	expected := [...]struct {
		name, text string
	}{
		{"directory.source-id", scope.ConnectionID},
		{"directory.provider-id", string(scope.ProviderID)},
		{"directory.organization-id", string(scope.OrganizationID)},
	}
	var seen [len(expected)]bool
	for _, field := range fields {
		for i, value := range expected {
			if field.Name != value.name {
				continue
			}
			if seen[i] || field.Value.Kind != identity.FeatureText || field.Value.Text != value.text {
				return false
			}
			seen[i] = true
			break
		}
	}
	return seen[0] && seen[1] && seen[2]
}
