package scimpostgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// DirectorySourcePassCursorKind selects the authenticated native custody purpose
// to prepare or recover. The zero value denies; kinds cannot convert purposes.
type DirectorySourcePassCursorKind uint8

const (
	// DirectorySourcePassUserCursor selects an ordinary native User successor.
	DirectorySourcePassUserCursor DirectorySourcePassCursorKind = iota + 1
	// DirectorySourcePassGroupCursor selects an ordinary native Group successor.
	DirectorySourcePassGroupCursor
	// DirectorySourcePassUserTerminal selects genuine exhausted User custody,
	// retained separately for the phase bridge and source-pass finish.
	DirectorySourcePassUserTerminal
	// DirectorySourcePassUserStart selects before-first-User custody only for
	// Advance preparation, not committed-child cursor successor recovery.
	DirectorySourcePassUserStart
)

// RecoverSealedDirectorySourcePassCursor authenticates existing server-internal
// native custody and rewraps it after 1..1000 exact original SSO User/role children.
// The caller must independently authenticate their committed receipts through
// the kernel and supply every authority-changing child in the selected prefix.
// Durable Organization effects must start at the stored original version and
// reach the current owner. An unrelated owner advance or native epoch change
// denies. Ordinary Group children need no Organization successor entry.
//
// Only the embedded OrganizationVersion changes. Profile, purpose, scope,
// keyset, epoch and all original authority observations and deadlines remain
// unchanged. This never renews authority, reads a fresh SCIM source observation,
// writes state or executes a child. Run it before Work: existing envelope-key IO
// is bounded by MaximumDuration, the caller and the original source deadline.
// Both before and after sealing, current native owners and the exact inventory
// epoch are checked. Subsequent reads and protected Work retain their own live
// fences. Returned bytes belong to the caller, remain within the existing 8192
// byte bound and require the identical configured owner/keyring after restart.
// Every failure returns nil; inputs must not be mutated concurrently.
func (s *GroupsService) RecoverSealedDirectorySourcePassCursor(ctx context.Context, kind DirectorySourcePassCursorKind, retained []byte, children []organizationpg.DirectorySourceCommittedChild) ([]byte, error) {
	if s == nil || s.native == nil || s.native.config == nil || s.native.organizations == nil || s.native.pool == nil ||
		ctx == nil || ctx.Err() != nil || len(children) == 0 || len(children) > 1000 {
		return nil, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, s.native.config().MaximumDuration)
	defer cancel()
	cursor, err := s.openDirectorySourcePassCursor(ctx, kind, retained)
	if err != nil {
		return nil, err
	}
	admission, err := s.native.restoreAdmission(cursor.admission, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	original := DirectorySourceObservation{source: s.native, admission: admission}
	bindings, err := original.bindings(ctx)
	if err != nil {
		return nil, err
	}
	ctx, finish := context.WithDeadline(ctx, bindings.ValidUntil)
	defer finish()
	scope := directorySuccessorScope(bindings)
	for _, child := range children {
		if !child.MatchesSource(scope) {
			return nil, identity.ForbiddenError{}
		}
	}
	current, err := s.native.organizations.ObserveCredentialAuthority(ctx, organization.CredentialAuthorityQuery{TenantID: bindings.Scope.TenantID, OrganizationID: bindings.Scope.OrganizationID})
	if err != nil {
		return nil, err
	}
	successor, err := s.native.organizations.RecoverSSODirectorySourceSuccessorChain(ctx, admission.organization, current, children)
	if err != nil {
		return nil, err
	}
	cursor.admission.OrganizationVersion = successor.Version
	original.admission.organization.Version = successor.Version
	if err := s.requireDirectorySourcePassCursorEpoch(ctx, original, cursor.epoch); err != nil {
		return nil, err
	}
	wire, err := s.sealDirectorySourcePassCursor(ctx, kind, cursor)
	if err != nil {
		return nil, err
	}
	// Existing envelope providers may perform IO. An intervening native write
	// must not turn a successfully sealed stale epoch into usable recovery output.
	if err := s.requireDirectorySourcePassCursorEpoch(ctx, original, cursor.epoch); err != nil {
		clear(wire)
		return nil, err
	}
	return wire, nil
}

func (s *GroupsService) openDirectorySourcePassCursor(ctx context.Context, kind DirectorySourcePassCursorKind, retained []byte) (DirectoryUserInventoryPageCursor, error) {
	switch kind {
	case DirectorySourcePassUserCursor:
		return s.openDirectoryUserInventoryPageCursor(ctx, retained)
	case DirectorySourcePassGroupCursor:
		group, err := s.openDirectoryGroupInventoryPageCursor(ctx, retained)
		return group.source, err
	case DirectorySourcePassUserTerminal:
		terminal, err := s.openDirectoryUserInventoryTerminal(ctx, retained)
		return terminal.source, err
	case DirectorySourcePassUserStart:
		// Before-first-User custody belongs only to SSO Advance preparation;
		// it is deliberately never opened as a page cursor here.
		return DirectoryUserInventoryPageCursor{}, identity.ForbiddenError{}
	default:
		return DirectoryUserInventoryPageCursor{}, identity.ForbiddenError{}
	}
}

func (s *GroupsService) sealDirectorySourcePassCursor(ctx context.Context, kind DirectorySourcePassCursorKind, cursor DirectoryUserInventoryPageCursor) ([]byte, error) {
	switch kind {
	case DirectorySourcePassUserCursor:
		return s.SealDirectoryUserInventoryPageCursor(ctx, cursor)
	case DirectorySourcePassGroupCursor:
		return s.SealDirectoryGroupInventoryPageCursor(ctx, DirectoryGroupInventoryPageCursor{source: cursor})
	case DirectorySourcePassUserTerminal:
		return s.SealDirectoryUserInventoryTerminal(ctx, DirectoryUserInventoryTerminal{source: cursor})
	case DirectorySourcePassUserStart:
		// Before-first-User custody is never resealed as a page cursor here.
		return nil, identity.ForbiddenError{}
	default:
		return nil, identity.ForbiddenError{}
	}
}

func (s *GroupsService) requireDirectorySourcePassCursorEpoch(ctx context.Context, original DirectorySourceObservation, expected DirectorySourceEpoch) error {
	current, err := s.ReadDirectorySourceEpoch(ctx, original)
	if err != nil {
		return err
	}
	if current != expected {
		return identity.ForbiddenError{}
	}
	return nil
}
