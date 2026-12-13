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
// keyring-envelope allowance. This closed input contains no resource projection.
const directoryUserInventoryCursorPlaintextBytes = 4096
const directoryUserInventoryCursorCiphertextBytes = directoryUserInventoryCursorPlaintextBytes + 4096

// This private wire shape, not the public cursor's generic serialization, owns
// the original observation. The existing native keyring authenticates it; it
// neither records a command nor supplies current source authority.
type directoryUserInventoryCursorInput struct {
	Schema                uint8
	Profile               [32]byte
	ProviderDeletionFence bool
	Scope                 scim.Scope
	ConnectionVersion     uint64
	Revision              uint64
	Admission             admissionSnapshot
	After                 string
}

// SealDirectoryUserInventoryPageCursor explicitly exports at most 8192 bytes
// of authenticated, encrypted server-internal continuation custody. The caller
// owns the returned bytes and may durably retain them across process restarts;
// they are not a client token, permission, SSO checkpoint or repair request.
// Generic cursor formatting and serialization remain redacted or forbidden.
//
// Retention preserves the exact original keyset, epoch and admission deadline:
// it cannot renew authority. Zero, foreign or expired cursors return no bytes.
// The identically configured owner must retain the original envelope key to
// continue. It performs no database writes or authority capture.
func (s *GroupsService) SealDirectoryUserInventoryPageCursor(ctx context.Context, cursor DirectoryUserInventoryPageCursor) ([]byte, error) {
	if s == nil || s.native == nil || s.native.config == nil || s.native.crypto == nil || ctx == nil || ctx.Err() != nil {
		return nil, identity.ForbiddenError{}
	}
	if _, err := cursor.restore(s.native); err != nil {
		return nil, err
	}
	c := s.native.config()
	ctx, cancel := context.WithTimeout(ctx, c.MaximumDuration)
	defer cancel()
	ctx, finish := context.WithDeadline(ctx, cursor.admission.ValidUntil)
	defer finish()
	aad, err := s.native.directoryUserInventoryCursorAAD()
	if err != nil {
		return nil, err
	}
	input := directoryUserInventoryCursorInput{Schema: 1, Profile: cursor.profile, ProviderDeletionFence: cursor.providerDeletionFence,
		Scope: cursor.epoch.Scope, ConnectionVersion: cursor.epoch.ConnectionVersion, Revision: cursor.epoch.Revision,
		Admission: cursor.admission, After: cursor.after}
	plain, err := json.Marshal(input)
	defer clear(plain)
	if err != nil || len(plain) > directoryUserInventoryCursorPlaintextBytes {
		return nil, identity.UnavailableError{}
	}
	sealed, err := s.native.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: c.ActiveEnvelopeKeyID, Context: aad})
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	wire, err := sealed.MarshalBinary()
	if err != nil || len(wire) > directoryUserInventoryCursorCiphertextBytes {
		clear(wire)
		return nil, identity.UnavailableError{}
	}
	if _, err := cursor.restore(s.native); err != nil || ctx.Err() != nil {
		clear(wire)
		return nil, identity.ForbiddenError{}
	}
	return wire, nil
}

// ContinueSealedDirectoryUserInventoryPage restores explicitly retained native
// server custody and reads its successor through ContinueDirectoryUserInventoryPage.
// A new process needs only these bytes and the identical configured owner/keyring,
// not the original in-memory cursor. The original authority observations and
// deadline remain unchanged; the existing live owner and inventory-epoch checks
// must still pass before any page or successor is disclosed. Every error returns
// the zero page. Missing, foreign, corrupt, changed or expired custody denies.
func (s *GroupsService) ContinueSealedDirectoryUserInventoryPage(ctx context.Context, retained []byte, budget scim.SnapshotBudget) (DirectoryUserInventoryPage, error) {
	cursor, err := s.openDirectoryUserInventoryPageCursor(ctx, retained)
	if err != nil {
		return DirectoryUserInventoryPage{}, err
	}
	return s.ContinueDirectoryUserInventoryPage(ctx, cursor, budget)
}

func (s *GroupsService) openDirectoryUserInventoryPageCursor(ctx context.Context, retained []byte) (DirectoryUserInventoryPageCursor, error) {
	var zero DirectoryUserInventoryPageCursor
	if s == nil || s.native == nil || s.native.config == nil || s.native.crypto == nil || ctx == nil || ctx.Err() != nil || len(retained) == 0 || len(retained) > directoryUserInventoryCursorCiphertextBytes {
		return zero, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, s.native.config().MaximumDuration)
	defer cancel()
	aad, err := s.native.directoryUserInventoryCursorAAD()
	if err != nil {
		return zero, err
	}
	sealed, err := envelope.ParseEnvelope(retained)
	if err != nil {
		return zero, identity.ForbiddenError{}
	}
	plain, err := s.native.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil || len(plain) > directoryUserInventoryCursorPlaintextBytes || ctx.Err() != nil {
		return zero, identity.ForbiddenError{}
	}
	var input directoryUserInventoryCursorInput
	if json.Unmarshal(plain, &input) != nil || input.Schema != 1 {
		return zero, identity.ForbiddenError{}
	}
	cursor := DirectoryUserInventoryPageCursor{profile: input.Profile, providerDeletionFence: input.ProviderDeletionFence,
		epoch:     DirectorySourceEpoch{Scope: input.Scope, ConnectionVersion: input.ConnectionVersion, Revision: input.Revision},
		admission: input.Admission, after: input.After}
	if _, err := cursor.restore(s.native); err != nil {
		return zero, err
	}
	return cursor, nil
}

func (s *Service) directoryUserInventoryCursorAAD() (envelope.Context, error) {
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
		"profile": "scim-native-directory-user-inventory-continuation-v1",
		"binding": base64.RawURLEncoding.EncodeToString(digest[:]),
	})
}
