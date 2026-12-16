package scimpostgres

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// DirectoryUserInventoryStart is opaque before-first-User selection custody.
// It retains one original native source observation and the current inventory
// epoch without traversing resources. Copies own no resources and may be used
// concurrently with the identically configured owner. It grants no mutation,
// synchronization or completion authority. Zero and expired values deny.
// Explicit sealing is required for server-internal retention across restart.
type DirectoryUserInventoryStart struct {
	source DirectoryUserInventoryPageCursor
}

// Ordinary User continuation uses schema 1 and exhausted User terminal uses
// schema 2 in the existing authenticated native envelope. A separate schema
// preserves the before-first purpose without relaxing either incumbent opener.
const directoryUserInventoryStartSchema = 3

// PrepareDirectoryUserInventoryStart captures the current native inventory epoch
// under the supplied original observation before reading any User page. Install
// DirectorySourceEpochMigrationSource first. It preserves the original authority
// observations and deadline; it never observes or renews source authority,
// traverses resources, locks writers or writes state. A later first-page read
// independently checks this same epoch and original authority in its snapshot.
func (s *GroupsService) PrepareDirectoryUserInventoryStart(ctx context.Context, original DirectorySourceObservation) (DirectoryUserInventoryStart, error) {
	var zero DirectoryUserInventoryStart
	if s == nil || s.native == nil || s.native.config == nil || ctx == nil || ctx.Err() != nil || original.source != s.native {
		return zero, identity.ForbiddenError{}
	}
	epoch, err := s.ReadDirectorySourceEpoch(ctx, original)
	if err != nil {
		return zero, err
	}
	admission, err := s.native.captureAdmission(ctx, original.admission)
	if err != nil {
		return zero, err
	}
	start := DirectoryUserInventoryStart{source: DirectoryUserInventoryPageCursor{
		profile: s.native.profile, providerDeletionFence: s.native.fenceSSOProviderDeletion,
		epoch: epoch, admission: admission,
	}}
	if _, err := start.restore(s.native); err != nil {
		return zero, err
	}
	return start, nil
}

func (start DirectoryUserInventoryStart) restore(native *Service) (DirectorySourceObservation, error) {
	var zero DirectorySourceObservation
	source := start.source
	if native == nil || native.config == nil || source.profile == ([32]byte{}) || source.profile != native.profile ||
		source.providerDeletionFence != native.fenceSSOProviderDeletion || source.after != "" ||
		source.epoch.Scope != native.config().Scope || source.epoch.ConnectionVersion != native.config().ConnectionVersion || source.epoch.Revision == 0 {
		return zero, identity.ForbiddenError{}
	}
	admission, err := native.restoreAdmission(source.admission, time.Now().UTC())
	if err != nil {
		return zero, err
	}
	return DirectorySourceObservation{source: native, admission: admission}, nil
}

// SealDirectoryUserInventoryStart explicitly exports at most 8192 bytes of
// encrypted, authenticated before-first-User custody. Returned bytes belong to
// the caller, not a protocol client. Retain the original native key for restart.
// This performs no database access or authority capture and cannot renew the
// original admission deadline. Zero, foreign or nonempty-keyset values deny.
func (s *GroupsService) SealDirectoryUserInventoryStart(ctx context.Context, start DirectoryUserInventoryStart) ([]byte, error) {
	if s == nil || s.native == nil || s.native.config == nil || s.native.crypto == nil || ctx == nil || ctx.Err() != nil {
		return nil, identity.ForbiddenError{}
	}
	if _, err := start.restore(s.native); err != nil {
		return nil, err
	}
	native := s.native
	ctx, cancel := context.WithTimeout(ctx, native.config().MaximumDuration)
	defer cancel()
	ctx, finish := context.WithDeadline(ctx, start.source.admission.ValidUntil)
	defer finish()
	aad, err := native.directoryUserInventoryCursorAAD()
	if err != nil {
		return nil, err
	}
	source := start.source
	input := directoryUserInventoryCursorInput{Schema: directoryUserInventoryStartSchema, Profile: source.profile,
		ProviderDeletionFence: source.providerDeletionFence, Scope: source.epoch.Scope,
		ConnectionVersion: source.epoch.ConnectionVersion, Revision: source.epoch.Revision, Admission: source.admission}
	plain, err := json.Marshal(input)
	defer clear(plain)
	if err != nil || len(plain) > directoryUserInventoryCursorPlaintextBytes {
		return nil, identity.UnavailableError{}
	}
	sealed, err := native.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: native.config().ActiveEnvelopeKeyID, Context: aad})
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	wire, err := sealed.MarshalBinary()
	if err != nil || len(wire) > directoryUserInventoryCursorCiphertextBytes {
		clear(wire)
		return nil, identity.UnavailableError{}
	}
	if _, err := start.restore(native); err != nil || ctx.Err() != nil {
		clear(wire)
		return nil, identity.ForbiddenError{}
	}
	return wire, nil
}

// ReadSealedDirectoryUserInventoryStart restores a retained original and selects
// its first bounded User page through the existing native snapshot reader. It
// cannot skip a resource, change the selected epoch, renew source authority or
// convert a continuation or terminal into an initial selector. Missing, foreign,
// changed or expired custody denies. Errors and byte overflow disclose no page,
// prefix, epoch or successor; a larger valid budget can retry the same original.
// It writes no state and confers no SSO progress or child-settlement authority.
func (s *GroupsService) ReadSealedDirectoryUserInventoryStart(ctx context.Context, retained []byte, budget scim.SnapshotBudget) (DirectoryUserInventoryPage, error) {
	var zero DirectoryUserInventoryPage
	start, err := s.openDirectoryUserInventoryStart(ctx, retained)
	if err != nil {
		return zero, err
	}
	original, err := start.restore(s.native)
	if err != nil {
		return zero, err
	}
	return s.readDirectoryUserInventoryPage(ctx, original, start.source, budget)
}

func (s *GroupsService) openDirectoryUserInventoryStart(ctx context.Context, retained []byte) (DirectoryUserInventoryStart, error) {
	var zero DirectoryUserInventoryStart
	if s == nil || s.native == nil || s.native.config == nil || s.native.crypto == nil || ctx == nil || ctx.Err() != nil ||
		len(retained) == 0 || len(retained) > directoryUserInventoryCursorCiphertextBytes {
		return zero, identity.ForbiddenError{}
	}
	native := s.native
	ctx, cancel := context.WithTimeout(ctx, native.config().MaximumDuration)
	defer cancel()
	aad, err := native.directoryUserInventoryCursorAAD()
	if err != nil {
		return zero, err
	}
	sealed, err := envelope.ParseEnvelope(retained)
	if err != nil {
		return zero, identity.ForbiddenError{}
	}
	plain, err := native.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil || len(plain) > directoryUserInventoryCursorPlaintextBytes || ctx.Err() != nil {
		return zero, identity.ForbiddenError{}
	}
	var input directoryUserInventoryCursorInput
	if json.Unmarshal(plain, &input) != nil || input.Schema != directoryUserInventoryStartSchema || input.After != "" {
		return zero, identity.ForbiddenError{}
	}
	start := DirectoryUserInventoryStart{source: DirectoryUserInventoryPageCursor{
		profile: input.Profile, providerDeletionFence: input.ProviderDeletionFence, admission: input.Admission,
		epoch: DirectorySourceEpoch{Scope: input.Scope, ConnectionVersion: input.ConnectionVersion, Revision: input.Revision}}}
	if _, err := start.restore(native); err != nil {
		return zero, err
	}
	return start, nil
}

// Format keeps initial selection custody out of diagnostics.
func (DirectoryUserInventoryStart) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimpostgres.DirectoryUserInventoryStart(redacted)"))
}

// MarshalJSON prevents implicit export of original source custody.
func (DirectoryUserInventoryStart) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText prevents implicit export of original source custody.
func (DirectoryUserInventoryStart) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
