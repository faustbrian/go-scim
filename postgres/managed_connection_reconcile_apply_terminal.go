package scimpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// This validates correlation and receipt shape only. It is not a storage
// witness; restoring custody additionally requires the native observation below.
func validateManagedReconcileApplyTerminal(binding identity.CommandBinding, version uint64, result identity.CommandResult) error {
	if result.Outcome != identity.CommitOutcomeCommitted {
		return identity.UnknownCommitError{CommandID: binding.CommandID}
	}
	operation := managedReconcileApplyRegistration().Operation
	if binding.ValidateFor(kernel.SCIMManagedReconcileGroupAddRegistration().Operation) == nil {
		operation = kernel.SCIMManagedReconcileGroupAddRegistration().Operation
	}
	if version == 0 || result.Validate() != nil || result.Binding != binding ||
		result.Feature == nil || result.Feature.Operation != operation ||
		result.Feature.BeforeVersion != version || result.Feature.AfterVersion != version {
		return identity.ForbiddenError{}
	}
	return nil
}

// Native terminal observation authenticates the original command's retained
// fingerprint and exact closed plan, not an audit's mere existence. It supplies
// the actual journal generation; no generation or child outcome is invented.
func (p *managedReconcileApplyPhase) restoreCommittedPreparation(ctx context.Context, coordinator *kernel.Coordinator, terminal identity.CommandResult) error {
	if p == nil || coordinator == nil || ctx == nil || p.command == (identity.Command{}) {
		return identity.ForbiddenError{}
	}
	if err := p.validateOriginalChild(p.input); err != nil {
		return err
	}
	binding := p.binding(p.input)
	version := p.input.Selector.ExpectedVersion
	if err := validateManagedReconcileApplyTerminal(binding, version, terminal); err != nil {
		return err
	}
	observed, retained, fingerprint, generation, err := coordinator.ObserveSCIMManagedReconcileApplyPreparation(
		ctx, p.command, p.caller("identity.user", string(p.admin.user)),
	)
	if err != nil {
		return err
	}
	if err := validateManagedReconcileApplyTerminal(binding, version, observed); err != nil {
		return err
	}
	if retained != p.preparationPlan() || observed.AuditEventID != terminal.AuditEventID ||
		fingerprint == ([32]byte{}) || generation == 0 {
		return identity.ForbiddenError{}
	}
	if p.fingerprint != ([32]byte{}) && p.fingerprint != fingerprint ||
		p.generation != 0 && p.generation != generation {
		return identity.ForbiddenError{}
	}
	p.fingerprint = fingerprint
	p.generation = generation
	p.committed = true
	return nil
}
