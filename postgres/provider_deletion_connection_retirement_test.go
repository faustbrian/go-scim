package scimpostgres

import (
	"context"
	"math"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

func connectionRetirementTestScope() SSOProviderDeletionConnectionRetirementScope {
	return SSOProviderDeletionConnectionRetirementScope{
		Scope:     scim.ConnectionScope{TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", OrganizationID: "AAAAAAAAAAAAAAAAAAAAAg", ProviderID: "AAAAAAAAAAAAAAAAAAAAAw", ProviderConnectionID: "AAAAAAAAAAAAAAAAAAAABA"},
		CascadeID: "AAAAAAAAAAAAAAAAAAAABQ", CascadeGeneration: 1, ExpectedVersion: 1,
	}
}

func TestSSOProviderConnectionRetirementCommandBindsEveryDimension(t *testing.T) {
	scope := connectionRetirementTestScope()
	fields, err := scope.Fields()
	if err != nil {
		t.Fatal(err)
	}
	operation := SSOProviderDeletionConnectionRetirementOperation()
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding := identity.CommandBinding{CommandID: commandID, TenantID: scope.Scope.TenantID,
		UserID: "AAAAAAAAAAAAAAAAAAAABg", ActorID: "AAAAAAAAAAAAAAAAAAAABg", ActorKind: authorization.SubjectUser,
		OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: 1,
		RecordID: string(scope.CascadeID), PolicyID: "sso", PolicyVersion: 1, CorrelationID: "retirement-unit"}
	for _, target := range []struct {
		name     string
		recordID string
	}{
		{"cascade subject", string(scope.CascadeID)},
		{"connection subject", string(scope.Scope.ProviderConnectionID)},
	} {
		t.Run(target.name, func(t *testing.T) {
			binding.RecordID = target.recordID
			command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: operation, Fields: fields})
			if err != nil || !matchesSSOProviderConnectionRetirementCommand(command, scope) {
				t.Fatal("exact command must match", err)
			}
			for _, change := range []func(*SSOProviderDeletionConnectionRetirementScope){
				func(s *SSOProviderDeletionConnectionRetirementScope) { s.Scope.TenantID = "AAAAAAAAAAAAAAAAAAAABw" },
				func(s *SSOProviderDeletionConnectionRetirementScope) {
					s.Scope.OrganizationID = "AAAAAAAAAAAAAAAAAAAABw"
				},
				func(s *SSOProviderDeletionConnectionRetirementScope) { s.Scope.ProviderID = "other-provider" },
				func(s *SSOProviderDeletionConnectionRetirementScope) {
					s.Scope.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAABw"
				},
				func(s *SSOProviderDeletionConnectionRetirementScope) { s.CascadeID = "AAAAAAAAAAAAAAAAAAAABw" },
				func(s *SSOProviderDeletionConnectionRetirementScope) { s.CascadeGeneration++ },
				func(s *SSOProviderDeletionConnectionRetirementScope) { s.ExpectedVersion++ },
			} {
				changed := scope
				change(&changed)
				if matchesSSOProviderConnectionRetirementCommand(command, changed) {
					t.Fatal("changed retirement scope reused an original command")
				}
			}
		})
	}
	for _, recordID := range []string{"AAAAAAAAAAAAAAAAAAAABw", "AAAAAAAAAAAAAAAAAAAABB", "scim-connection-alias", string(scope.Scope.ProviderConnectionID) + "-alias"} {
		t.Run("reject "+recordID, func(t *testing.T) {
			binding.RecordID = recordID
			command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: operation, Fields: fields})
			if err != nil {
				t.Fatal(err)
			}
			if matchesSSOProviderConnectionRetirementCommand(command, scope) {
				t.Fatal("foreign or aliased subject reused an exact retirement command")
			}
		})
	}
}

func TestSSOProviderConnectionRetirementInvalidInputsHaveNoTransition(t *testing.T) {
	for _, change := range []func(*SSOProviderDeletionConnectionRetirementScope){
		func(s *SSOProviderDeletionConnectionRetirementScope) { s.Scope.TenantID = "" },
		func(s *SSOProviderDeletionConnectionRetirementScope) { s.Scope.OrganizationID = "malformed" },
		func(s *SSOProviderDeletionConnectionRetirementScope) { s.Scope.ProviderID = "foreign/provider" },
		func(s *SSOProviderDeletionConnectionRetirementScope) { s.Scope.ProviderConnectionID = "malformed" },
		func(s *SSOProviderDeletionConnectionRetirementScope) { s.CascadeID = "malformed" },
		func(s *SSOProviderDeletionConnectionRetirementScope) { s.CascadeGeneration = 0 },
		func(s *SSOProviderDeletionConnectionRetirementScope) { s.ExpectedVersion = 0 },
		func(s *SSOProviderDeletionConnectionRetirementScope) { s.ExpectedVersion = math.MaxUint64 },
	} {
		scope := connectionRetirementTestScope()
		change(&scope)
		if fields, err := scope.Fields(); err == nil || fields != nil || scope.Transition() != (kernel.LifecyclePlan{}) {
			t.Fatal("invalid scope produced command fields or lifecycle")
		}
	}
	var service *ManagedConnectionService
	if result, err := service.RetireSSOProviderConnection(context.Background(), kernel.Work{}, nil, identity.Command{}, connectionRetirementTestScope(), organization.CredentialAuthorityObservation{}); err == nil || result != (SSOProviderDeletionConnectionRetirementResult{}) {
		t.Fatal("zero service or unbound Work admitted an effect")
	}
}
