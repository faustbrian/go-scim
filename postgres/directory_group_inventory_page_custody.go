package scimpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// Reuse preparation.go's 4 KiB scalar-provenance allowance and 4 KiB native
// keyring-envelope allowance. This closed input contains no Group projection.
const directoryGroupInventoryCursorPlaintextBytes = 4096
const directoryGroupInventoryCursorCiphertextBytes = directoryGroupInventoryCursorPlaintextBytes + 4096

// Group custody has a distinct authenticated purpose from User custody, even
// though both native readers retain the same source observation shape.
type directoryGroupInventoryCursorInput struct {
	Schema                uint8
	Profile               [32]byte
	ProviderDeletionFence bool
	Scope                 scim.Scope
	ConnectionVersion     uint64
	Revision              uint64
	Admission             admissionSnapshot
	After                 string
}

// SealDirectoryGroupInventoryPageCursor explicitly exports at most 8192 bytes
// of authenticated, encrypted server-internal Group continuation custody. The
// caller owns the returned bytes and may retain them across process restarts;
// they are not a client token, permission, SSO checkpoint or repair request.
// Generic cursor formatting and serialization remain redacted or forbidden.
//
// Retention preserves the exact original profile, epoch, keyset and admission
// deadline; it cannot renew authority. Zero, foreign or expired cursors return
// no bytes. The identically configured owner must retain the original envelope
// key to continue. This performs no database writes or authority capture.
func (s *GroupsService) SealDirectoryGroupInventoryPageCursor(ctx context.Context, cursor DirectoryGroupInventoryPageCursor) ([]byte, error) {
	if s == nil || s.native == nil || s.native.config == nil || s.native.crypto == nil || ctx == nil || ctx.Err() != nil {
		return nil, identity.ForbiddenError{}
	}
	source := cursor.source
	if _, err := source.restore(s.native); err != nil {
		return nil, err
	}
	c := s.native.config()
	ctx, cancel := context.WithTimeout(ctx, c.MaximumDuration)
	defer cancel()
	ctx, finish := context.WithDeadline(ctx, source.admission.ValidUntil)
	defer finish()
	aad, err := s.native.directoryGroupInventoryCursorAAD()
	if err != nil {
		return nil, err
	}
	input := directoryGroupInventoryCursorInput{Schema: 1, Profile: source.profile, ProviderDeletionFence: source.providerDeletionFence,
		Scope: source.epoch.Scope, ConnectionVersion: source.epoch.ConnectionVersion, Revision: source.epoch.Revision,
		Admission: source.admission, After: source.after}
	plain, err := json.Marshal(input)
	defer clear(plain)
	if err != nil || len(plain) > directoryGroupInventoryCursorPlaintextBytes {
		return nil, identity.UnavailableError{}
	}
	sealed, err := s.native.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: c.ActiveEnvelopeKeyID, Context: aad})
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	wire, err := sealed.MarshalBinary()
	if err != nil || len(wire) > directoryGroupInventoryCursorCiphertextBytes {
		clear(wire)
		return nil, identity.UnavailableError{}
	}
	if _, err := source.restore(s.native); err != nil || ctx.Err() != nil {
		clear(wire)
		return nil, identity.ForbiddenError{}
	}
	return wire, nil
}

// ContinueSealedDirectoryGroupInventoryPage restores explicitly retained native
// Group custody and reads its successor through ContinueDirectoryGroupInventoryPage.
// A new process needs only these bytes and the identical configured owner/keyring,
// not the original in-memory cursor. Original authority observations and deadline
// remain unchanged; existing live owner and inventory-epoch checks must still
// pass before any page or successor is disclosed. Every error returns the zero
// page. Missing, foreign, corrupt, changed or expired custody denies. User
// continuation bytes cannot select a Group page, nor can Group bytes select Users.
func (s *GroupsService) ContinueSealedDirectoryGroupInventoryPage(ctx context.Context, retained []byte, budget scim.SnapshotBudget) (DirectoryGroupInventoryPage, error) {
	cursor, err := s.openDirectoryGroupInventoryPageCursor(ctx, retained)
	if err != nil {
		return DirectoryGroupInventoryPage{}, err
	}
	return s.ContinueDirectoryGroupInventoryPage(ctx, cursor, budget)
}

func (s *GroupsService) openDirectoryGroupInventoryPageCursor(ctx context.Context, retained []byte) (DirectoryGroupInventoryPageCursor, error) {
	var zero DirectoryGroupInventoryPageCursor
	if s == nil || s.native == nil || s.native.config == nil || s.native.crypto == nil || ctx == nil || ctx.Err() != nil || len(retained) == 0 || len(retained) > directoryGroupInventoryCursorCiphertextBytes {
		return zero, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, s.native.config().MaximumDuration)
	defer cancel()
	aad, err := s.native.directoryGroupInventoryCursorAAD()
	if err != nil {
		return zero, err
	}
	sealed, err := envelope.ParseEnvelope(retained)
	if err != nil {
		return zero, identity.ForbiddenError{}
	}
	plain, err := s.native.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil || len(plain) > directoryGroupInventoryCursorPlaintextBytes || ctx.Err() != nil {
		return zero, identity.ForbiddenError{}
	}
	var input directoryGroupInventoryCursorInput
	if json.Unmarshal(plain, &input) != nil || input.Schema != 1 {
		return zero, identity.ForbiddenError{}
	}
	source := DirectoryUserInventoryPageCursor{profile: input.Profile, providerDeletionFence: input.ProviderDeletionFence,
		epoch:     DirectorySourceEpoch{Scope: input.Scope, ConnectionVersion: input.ConnectionVersion, Revision: input.Revision},
		admission: input.Admission, after: input.After}
	if _, err := source.restore(s.native); err != nil {
		return zero, err
	}
	return DirectoryGroupInventoryPageCursor{source: source}, nil
}

func (s *Service) directoryGroupInventoryCursorAAD() (envelope.Context, error) {
	c := s.config()
	// NewService's native profile commits the configured scope, principal,
	// credential, policy/configuration, mapping, limits and connection version.
	// The provider-deletion fence is selected separately and must also match.
	frame, err := json.Marshal(struct {
		Profile [32]byte
		Scope   scim.Scope
		Actor   identity.ActorID
		Version uint64
		Fence   bool
	}{s.profile, c.Scope, c.ActorID, c.ConnectionVersion, s.fenceSSOProviderDeletion})
	defer clear(frame)
	if err != nil {
		return envelope.Context{}, identity.UnavailableError{}
	}
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{
		"profile": "scim-native-directory-group-inventory-continuation-v1",
		"binding": base64.RawURLEncoding.EncodeToString(digest[:]),
	})
}
