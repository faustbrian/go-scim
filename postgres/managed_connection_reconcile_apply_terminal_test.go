package scimpostgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// Shape tests cannot mint trusted terminal evidence. Production additionally
// obtains exact original fingerprint/generation from the native owner lookup.
func TestManagedReconcileApplyTerminalReceiptRequiresExactPreparation(t *testing.T) {
	op := managedReconcileApplyRegistration().Operation
	binding := identity.CommandBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant", UserID: "administrator",
		ActorID: "administrator", ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		PolicyID: "policy", PolicyVersion: 1, CorrelationID: "AAAAAAAAAAAAAAAAAAAAAQ", RecordID: "connection",
	}
	result := identity.CommandResult{
		Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "native-preparation-audit",
		Feature: &identity.FeatureReceipt{Operation: op, BeforeVersion: 3, AfterVersion: 3},
	}
	if err := validateManagedReconcileApplyTerminal(binding, 3, result); err != nil {
		t.Fatal("exact committed preparation receipt rejected", err)
	}
	for _, test := range []struct {
		name   string
		change func(*identity.CommandResult)
	}{
		{"foreign original", func(r *identity.CommandResult) { r.Binding.CommandID = "AAAAAAAAAAAAAAAAAAAAAg" }},
		{"foreign actor", func(r *identity.CommandResult) { r.Binding.ActorID = "another-administrator" }},
		{"foreign tenant", func(r *identity.CommandResult) { r.Binding.TenantID = "another-tenant" }},
		{"foreign connection", func(r *identity.CommandResult) { r.Binding.RecordID = "another-connection" }},
		{"foreign correlation", func(r *identity.CommandResult) { r.Binding.CorrelationID = "another-parent" }},
		{"foreign operation", func(r *identity.CommandResult) { r.Feature.Operation.OperationID = managedReconcileApplyPreparedAction }},
		{"connection changed", func(r *identity.CommandResult) { r.Feature.AfterVersion = 4 }},
		{"wrong original version", func(r *identity.CommandResult) { r.Feature.BeforeVersion = 2; r.Feature.AfterVersion = 2 }},
		{"missing audit receipt", func(r *identity.CommandResult) { r.AuditEventID = "" }},
		{"missing feature", func(r *identity.CommandResult) { r.Feature = nil }},
		{"unknown outcome", func(r *identity.CommandResult) { r.Outcome = identity.CommitOutcomeUnknown }},
		{"not committed", func(r *identity.CommandResult) { r.Outcome = identity.CommitOutcomeNotCommitted }},
		{"in progress", func(r *identity.CommandResult) {
			r.Outcome = identity.CommitOutcomeInProgress
			r.RetryAfter = time.Second
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := result
			feature := *result.Feature
			changed.Feature = &feature
			test.change(&changed)
			if validateManagedReconcileApplyTerminal(binding, 3, changed) == nil {
				t.Fatal("foreign or nonterminal receipt authenticated original preparation")
			}
		})
	}
}
