package scimpostgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"math"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// ConnectionDeletionStandalonePreparationDispositionPermission authorizes
// disposing an exact retired PATCH preparation, not its historical result.
const ConnectionDeletionStandalonePreparationDispositionPermission authorization.Action = "scim:dispose-standalone-preparation"

// ConnectionDeletionStandalonePreparationRequest selects one original managed
// standalone User PATCH and the exact pending deletion and clear hold.
type ConnectionDeletionStandalonePreparationRequest struct {
	Scope             ConnectionDeletionBulkScope
	HoldRevision      uint64
	OriginalCommandID identity.CommandID
}

// ConnectionDeletionStandalonePreparationResult is a redacted receipt for one
// original preparation. It does not prove that all retained data was disposed.
type ConnectionDeletionStandalonePreparationResult struct {
	CommandID         identity.CommandID
	HoldRevision      uint64
	OriginalCommandID identity.CommandID
}

// WithConnectionDeletionStandalonePreparationDisposition opts in on a copy.
// Install both kernel migration steps first. The independent retention policy
// runs outside SQL locks. Advance the kernel actor authorization version when
// effective permission changes.
func (s *ManagedConnectionService) WithConnectionDeletionStandalonePreparationDisposition(policy authorization.Service) (*ManagedConnectionService, error) {
	if s == nil || s.writer == nil || policy == nil {
		return nil, ErrInvalidConfiguration
	}
	selected := *s
	selected.deletionStandalonePreparationPolicy = policy
	return &selected, nil
}

// DisposeConnectionDeletionStandalonePreparation irreversibly clears the
// encrypted input for the exact committed managed User PATCH, or an explicitly
// selected unstarted preparation with known provenance. It requires the
// native deletion checkpoints, current clear hold and independent retention
// authorization. It keeps the original command, correlation and directory
// result. Retry an unknown result with the original key, request and currently
// authorized administrator; replay returns only the original receipt.
func (s *ManagedConnectionService) DisposeConnectionDeletionStandalonePreparation(ctx context.Context, auth organization.Authentication,
	request ConnectionDeletionStandalonePreparationRequest, key identity.IdempotencyKey,
) (ConnectionDeletionStandalonePreparationResult, error) {
	return s.disposeConnectionDeletionStandalonePreparation(ctx, adminDeletionCaller{auth: auth}, request, key)
}

func (s *ManagedConnectionService) disposeConnectionDeletionStandalonePreparation(ctx context.Context, caller deletionCaller,
	request ConnectionDeletionStandalonePreparationRequest, key identity.IdempotencyKey,
) (ConnectionDeletionStandalonePreparationResult, error) {
	var zero ConnectionDeletionStandalonePreparationResult
	if ctx == nil || s == nil || s.writer == nil || key == (identity.IdempotencyKey{}) {
		return zero, ErrInvalidConfiguration
	}
	if s.deletionStandalonePreparationPolicy == nil {
		return zero, identity.ForbiddenError{}
	}
	_, originalErr := identity.ParseCommandID(string(request.OriginalCommandID))
	if originalErr != nil || !request.Scope.valid() || request.HoldRevision == 0 || request.HoldRevision > math.MaxInt64 {
		return zero, identity.InvalidInputError{Field: "scim_deletion_standalone_preparation"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	p, err := caller.worker(ctx, s, ConnectionDeletionBulkProgressScope{
		Inventory: request.Scope, ExpectedRevision: request.HoldRevision,
	})
	if err != nil {
		return zero, err
	}
	p.standalonePreparationDisposition = &request
	command, err := p.runDeletionDisposition(ctx, key)
	if err != nil {
		return zero, err
	}
	args, err := p.standalonePreparationReceiptArgs(command.CommandID)
	if err != nil {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	var disposed bool
	if err := s.pool.Raw().QueryRow(ctx, standalonePreparationReceiptSQL, args...).Scan(&disposed); err != nil || !disposed {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	if err := caller.recheck(ctx, p); err != nil {
		return zero, err
	}
	if err := p.authorizeDeletionDisposition(ctx); err != nil {
		return zero, err
	}
	return ConnectionDeletionStandalonePreparationResult{CommandID: command.CommandID, HoldRevision: request.HoldRevision, OriginalCommandID: request.OriginalCommandID}, nil
}

const standalonePreparationProfileSQL = `SELECT c.configuration_digest FROM scim.connection_delete_cascades d
 JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)` + connectionDeletionHoldAdmissionWhere + `
 AND c.state='deletion-pending' AND c.version=d.aggregate_version AND c.command_id=d.command_id`

const standalonePreparationReceiptSQL = `SELECT EXISTS (SELECT 1 FROM scim.connection_delete_cascades d
 JOIN identity.request_key_mappings r ON r.tenant_id=d.tenant_id` + connectionDeletionHoldAdmissionWhere + `
 AND r.command_id=$9 AND r.request_preparation_erased_by=$10 AND r.namespace=$11 AND r.request_preparation_ciphertext IS NULL)`

func (p *managedBulkProgressWorker) standalonePreparationKeys() (kernel.RequestKeyConfig, error) {
	config := p.writer.config.Provisioning
	scope := p.scope.Inventory.Connection
	keys := config.RequestKeys
	namespace, err := scopedNativeRequestNamespace(keys.Namespace, scim.Scope{TenantID: scope.TenantID,
		OrganizationID: scope.OrganizationID, ProviderID: string(scope.ProviderID), ConnectionID: string(scope.ProviderConnectionID)})
	if err != nil {
		return kernel.RequestKeyConfig{}, identity.UnavailableError{}
	}
	keys.Namespace, keys.Policy = namespace+managedPatchNamespaceSuffix, p.writer.keys.Policy
	return keys, nil
}

func (p *managedBulkProgressWorker) standalonePreparationReceiptArgs(command identity.CommandID) ([]any, error) {
	keys, err := p.standalonePreparationKeys()
	if err != nil {
		return nil, err
	}
	original, _ := base64.RawURLEncoding.DecodeString(string(p.standalonePreparationDisposition.OriginalCommandID))
	disposition, _ := base64.RawURLEncoding.DecodeString(string(command))
	return append(p.scope.Inventory.args(), original, disposition, keys.Namespace), nil
}

func (p *managedBulkProgressWorker) applyStandalonePreparationDisposition(ctx context.Context, w kernel.Work, command identity.Command) error {
	if err := p.requireDeletionDispositionAdmission(ctx, w); err != nil {
		return err
	}
	keys, err := p.standalonePreparationKeys()
	if err != nil {
		return err
	}
	rows, err := w.Query(ctx, standalonePreparationProfileSQL, p.scope.Inventory.args()...)
	var profile []byte
	err = readSingleSSOProviderSettlementRow(rows, err, func(row settlementRow) error { return row.Scan(&profile) })
	if err != nil || len(profile) != 32 {
		return identity.UnavailableError{}
	}
	original := p.standalonePreparationDisposition.OriginalCommandID
	var retained kernel.SCIMStandalonePatchRetirementInput
	actor := p.writer.config.Provisioning.ActorID
	if p.writer.standalonePatchPreparationProvenance {
		scope := p.scope.Inventory.Connection
		expected := kernel.SCIMStandalonePatchPreparationScope{
			OrganizationID: identity.SubjectID(scope.OrganizationID),
			ProviderID:     string(scope.ProviderID),
			ConnectionID:   identity.SubjectID(scope.ProviderConnectionID),
		}
		switch {
		case p.writer.terminalPreconditionPatchDisposition:
			retained, err = w.ReadSCIMStandalonePatchPreparationForRetirementWithPrecondition(ctx, p, command, original, keys, actor, expected)
		case p.writer.unstartedStandalonePatchRetirement:
			retained, err = w.ReadSCIMStandalonePatchPreparationForRetirement(ctx, p, command, original, keys, actor, expected)
		default:
			retained.Binding, retained.RecordID, retained.Ciphertext, retained.Profile, err = w.ReadSCIMStandalonePatchPreparationWithProvenance(ctx, p, command, original, keys, actor, expected)
		}
	} else {
		retained.Binding, retained.RecordID, retained.Ciphertext, err = w.ReadSCIMStandalonePatchPreparation(ctx, p, command, original, keys, actor)
	}
	defer clear(retained.Ciphertext)
	if err != nil {
		return err
	}
	// Only committed legacy inputs may authenticate under the current profile.
	// Unstarted and precondition-aborted origins must retain their own profile.
	if !retained.Unstarted && retained.Profile == ([32]byte{}) {
		retained.Profile = [32]byte(profile)
	}
	if err := p.authenticateStandalonePreparation(ctx, retained); err != nil {
		return err
	}
	return w.EraseSCIMStandalonePatchPreparation(ctx, p, command, original)
}

func (p *managedBulkProgressWorker) authenticateStandalonePreparation(ctx context.Context, retained kernel.SCIMStandalonePatchRetirementInput) error {
	if retained.Profile == ([32]byte{}) || len(retained.Ciphertext) == 0 || len(retained.Ciphertext) > originalCiphertextBytes {
		return identity.UnavailableError{}
	}
	aad, err := originalPreparationAAD(retained.Binding, retained.Profile)
	if err != nil {
		return err
	}
	sealed, err := envelope.ParseEnvelope(retained.Ciphertext)
	if err != nil {
		return identity.UnavailableError{}
	}
	// The writer uses the concrete local keyring. Opening solely for integrity
	// under deletion locks makes no provider, authority or storage callback.
	plain, err := p.writer.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	var input originalInput
	if err != nil || len(plain) > originalPlaintextBytes || json.Unmarshal(plain, &input) != nil ||
		input.Schema != 2 || input.Profile != retained.Profile || input.Command != retained.Binding.Admission.CommandID || input.Operation != scim.UserPatch {
		return identity.UnavailableError{}
	}
	if retained.Unstarted {
		if retained.RecordID != "" {
			return identity.UnavailableError{}
		}
		// No original journal exists. Validate the authenticated sealed target
		// with the native PATCH codec, without creating an execution phase or
		// treating historical admission as current authority.
		validation := nativePhase{intent: scim.WriteIntent{Operation: scim.UserPatch, ResourceID: input.ID}}
		return validation.validateUserOriginal(input)
	}
	if input.ID != retained.RecordID {
		return identity.UnavailableError{}
	}
	return nil
}

func (p *managedBulkProgressWorker) recoverStandalonePreparationDisposition(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	binding, registration, transition, err := w.FeatureScope(p)
	_, expected := p.lifecycle()
	if err != nil || binding != p.binding(p.input.CommandID) || registration != p.registration() || transition != expected {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	args, err := p.standalonePreparationReceiptArgs(binding.CommandID)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	rows, err := w.Query(ctx, standalonePreparationReceiptSQL, args...)
	var disposed bool
	err = readSingleSSOProviderSettlementRow(rows, err, func(row settlementRow) error { return row.Scan(&disposed) })
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if !disposed {
		return kernel.RecoveryNotCommitted, nil
	}
	return kernel.RecoveryCommitted, nil
}
