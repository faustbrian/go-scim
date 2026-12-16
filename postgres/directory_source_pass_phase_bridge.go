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

// DirectoryUserInventoryTerminal is opaque original source custody issued only
// by a successfully rechecked final native User page, including empty inventory.
// It retains that source's exact configuration, epoch and original deadline.
// The zero value denies. Copies own no resources and may be used concurrently
// with the identically configured native owner. It is not a checkpoint, source
// observation or permission, and cannot authorize mutation or SSO completion.
// Explicit sealing is required for server-internal retention across restart.
type DirectoryUserInventoryTerminal struct {
	source DirectoryUserInventoryPageCursor
}

// Ordinary native User successor custody uses schema 1. Reusing the bounded
// native input and authenticated envelope with a distinct schema keeps terminal
// custody separate without allowing an empty keyset into ordinary continuation.
const directoryUserInventoryTerminalSchema = 2

func (t DirectoryUserInventoryTerminal) restore(native *Service) (DirectorySourceObservation, error) {
	var zero DirectorySourceObservation
	cursor := t.source
	if native == nil || native.config == nil || cursor.profile == ([32]byte{}) || cursor.profile != native.profile ||
		cursor.providerDeletionFence != native.fenceSSOProviderDeletion || cursor.after != "" ||
		cursor.epoch.Scope != native.config().Scope || cursor.epoch.ConnectionVersion != native.config().ConnectionVersion || cursor.epoch.Revision == 0 {
		return zero, identity.ForbiddenError{}
	}
	original, err := native.restoreAdmission(cursor.admission, time.Now().UTC())
	if err != nil {
		return zero, err
	}
	return DirectorySourceObservation{source: native, admission: original}, nil
}

// SealDirectoryUserInventoryTerminal exports at most 8192 bytes of encrypted,
// authenticated server-internal terminal custody. Returned bytes belong to the
// caller. The native owner and original envelope key must remain available for
// restart. Zero, foreign or expired terminals return no bytes. This performs no
// authority capture, database writes or generation progress; current source and
// epoch are checked when the retained terminal selects its first Groups page.
func (s *GroupsService) SealDirectoryUserInventoryTerminal(ctx context.Context, terminal DirectoryUserInventoryTerminal) ([]byte, error) {
	if s == nil || s.native == nil || s.native.config == nil || s.native.crypto == nil || ctx == nil || ctx.Err() != nil {
		return nil, identity.ForbiddenError{}
	}
	if _, err := terminal.restore(s.native); err != nil {
		return nil, err
	}
	native := s.native
	ctx, cancel := context.WithTimeout(ctx, native.config().MaximumDuration)
	defer cancel()
	ctx, finish := context.WithDeadline(ctx, terminal.source.admission.ValidUntil)
	defer finish()
	aad, err := native.directoryUserInventoryCursorAAD()
	if err != nil {
		return nil, err
	}
	cursor := terminal.source
	input := directoryUserInventoryCursorInput{Schema: directoryUserInventoryTerminalSchema, Profile: cursor.profile,
		ProviderDeletionFence: cursor.providerDeletionFence, Scope: cursor.epoch.Scope,
		ConnectionVersion: cursor.epoch.ConnectionVersion, Revision: cursor.epoch.Revision, Admission: cursor.admission}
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
	if _, err := terminal.restore(native); err != nil || ctx.Err() != nil {
		clear(wire)
		return nil, identity.ForbiddenError{}
	}
	return wire, nil
}

// ContinueSealedDirectoryUserInventoryToGroups reads the first bounded native
// Groups page from retained terminal User custody. Only the exact original
// native configuration, authority, connection epoch and deadline are restored;
// the caller supplies no observation, replacement epoch or phase. Current owner
// and epoch checks remain native. Retrying consumes nothing and returns the same
// selection while its original remains valid. Ordinary native Group continuation
// owns subsequent pages. Errors and byte overflow disclose only a zero page.
// This neither renews freshness nor changes access or finishes a generation.
func (s *GroupsService) ContinueSealedDirectoryUserInventoryToGroups(ctx context.Context, retained []byte, budget scim.SnapshotBudget) (DirectoryGroupInventoryPage, error) {
	if s == nil || s.native == nil || s.native.config == nil || ctx == nil {
		return DirectoryGroupInventoryPage{}, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, s.native.config().MaximumDuration)
	defer cancel()
	terminal, err := s.openDirectoryUserInventoryTerminal(ctx, retained)
	if err != nil {
		return DirectoryGroupInventoryPage{}, err
	}
	original, err := terminal.restore(s.native)
	if err != nil {
		return DirectoryGroupInventoryPage{}, err
	}
	// This native reader checks the captured epoch inside its own snapshot and
	// repeats the live owner/epoch fence before disclosing a page or successor.
	return s.readDirectoryGroupInventoryPage(ctx, original, terminal.source, budget)
}

func (s *GroupsService) openDirectoryUserInventoryTerminal(ctx context.Context, retained []byte) (DirectoryUserInventoryTerminal, error) {
	var zero DirectoryUserInventoryTerminal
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
	if json.Unmarshal(plain, &input) != nil || input.Schema != directoryUserInventoryTerminalSchema || input.After != "" {
		return zero, identity.ForbiddenError{}
	}
	terminal := DirectoryUserInventoryTerminal{source: DirectoryUserInventoryPageCursor{
		profile: input.Profile, providerDeletionFence: input.ProviderDeletionFence, admission: input.Admission,
		epoch: DirectorySourceEpoch{Scope: input.Scope, ConnectionVersion: input.ConnectionVersion, Revision: input.Revision}}}
	if _, err := terminal.restore(native); err != nil {
		return zero, err
	}
	return terminal, nil
}

func (DirectoryUserInventoryTerminal) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimpostgres.DirectoryUserInventoryTerminal(redacted)"))
}

// MarshalJSON prevents implicit export of original terminal source custody.
func (DirectoryUserInventoryTerminal) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText prevents implicit export of original terminal source custody.
func (DirectoryUserInventoryTerminal) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
