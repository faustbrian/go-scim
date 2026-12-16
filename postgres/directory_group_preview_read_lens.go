package scimpostgres

import (
	"context"
	"fmt"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

// DirectoryGroupPreviewReadLens permits only bounded native User inventory,
// direct Group-edge and original source-epoch reads. It privately retains the
// authenticated Group continuation or exhausted User terminal's exact owner,
// profile, epoch and original admission/deadline. It never exposes a
// DirectorySourceObservation, which other APIs can accept for mutation or
// managed work. Copies are safe for concurrent
// reads and own no resources; zero, changed or expired originals deny. This is
// neither an SSO checkpoint nor permission to apply any result.
type DirectoryGroupPreviewReadLens struct {
	owner    *GroupsService
	cursor   DirectoryGroupInventoryPageCursor
	terminal bool
}

// ContinueSealedDirectoryGroupInventoryPageWithPreviewReads reads the same
// successor as ContinueSealedDirectoryGroupInventoryPage and returns a closed
// read-only lens over that exact restored original source. No source authority,
// freshness or deadline is renewed. Errors return the zero page and zero lens.
// A byte-over-budget read retains the existing zero-page/nil-error behavior and
// returns a valid same-original lens for bounded preview checks and retries.
func (s *GroupsService) ContinueSealedDirectoryGroupInventoryPageWithPreviewReads(ctx context.Context, retained []byte, budget scim.SnapshotBudget) (DirectoryGroupInventoryPage, DirectoryGroupPreviewReadLens, error) {
	cursor, err := s.openDirectoryGroupInventoryPageCursor(ctx, retained)
	if err != nil {
		return DirectoryGroupInventoryPage{}, DirectoryGroupPreviewReadLens{}, err
	}
	page, err := s.ContinueDirectoryGroupInventoryPage(ctx, cursor, budget)
	if err != nil {
		return DirectoryGroupInventoryPage{}, DirectoryGroupPreviewReadLens{}, err
	}
	return page, DirectoryGroupPreviewReadLens{owner: s, cursor: cursor}, nil
}

// ReadUserInventory uses the original source for the existing complete-or-over-
// budget native User read. Both budget fields remain required and configured
// limits still apply. Original epoch drift, authority loss, malformed storage or
// expiry returns an error and zero inventory; no prefix is disclosed.
func (l DirectoryGroupPreviewReadLens) ReadUserInventory(ctx context.Context, budget scim.SnapshotBudget) (DirectoryUserInventory, error) {
	observation, err := l.original(ctx)
	if err != nil {
		return DirectoryUserInventory{}, err
	}
	result, err := l.owner.ReadDirectoryUserInventory(ctx, observation, budget)
	if err != nil {
		return DirectoryUserInventory{}, err
	}
	if _, err := l.ReadSourceEpoch(ctx); err != nil {
		return DirectoryUserInventory{}, err
	}
	return result, nil
}

// ReadUsersByResourceIDs reads only the distinct canonical IDs referenced by a
// bounded Group preview under its exact original source and epoch. Complete
// exhausts only that explicit list; omitted/missing IDs are unproven, never
// deletion authority. Native selection, configured budget, classification and
// current authority/deadline checks apply, including on no-prefix overflow.
func (l DirectoryGroupPreviewReadLens) ReadUsersByResourceIDs(ctx context.Context, ids []string, budget scim.SnapshotBudget) (DirectoryUserInventory, error) {
	observation, err := l.original(ctx)
	if err != nil {
		return DirectoryUserInventory{}, err
	}
	return l.owner.ReadDirectoryUsersByResourceIDs(ctx, observation, l.cursor.source.epoch, ids, budget)
}

// ReadGroupEdgeStates checks the existing bounded 1..128 direct edges in input
// order under the exact original source, not a fresh observation. Original epoch
// drift and existing authority, storage and expiry failures return no states.
// No edge state conveys permission or changes a local mapping or grant.
func (l DirectoryGroupPreviewReadLens) ReadGroupEdgeStates(ctx context.Context, edges []DirectoryGroupRoleEdge) ([]DirectoryGroupEdgeState, error) {
	observation, err := l.original(ctx)
	if err != nil {
		return nil, err
	}
	result, err := l.owner.ReadDirectoryGroupEdgeStates(ctx, observation, edges)
	if err != nil {
		return nil, err
	}
	if _, err := l.ReadSourceEpoch(ctx); err != nil {
		return nil, err
	}
	return result, nil
}

// ReadSourceEpoch rechecks the exact original Group inventory epoch under its
// original authority and deadline. Drift returns Forbidden and zero, never a new
// baseline. Like Group pages, it checks owners before its final epoch sample so
// a projection committed during those checks invalidates the result. It does
// not lock writers or extend source freshness.
func (l DirectoryGroupPreviewReadLens) ReadSourceEpoch(ctx context.Context) (DirectorySourceEpoch, error) {
	observation, err := l.original(ctx)
	if err != nil {
		return DirectorySourceEpoch{}, err
	}
	native := l.owner.native
	ctx, cancel := context.WithTimeout(ctx, native.config().MaximumDuration)
	defer cancel()
	bindings, err := observation.bindings(ctx)
	if err != nil {
		return DirectorySourceEpoch{}, err
	}
	ctx, finish := context.WithDeadline(ctx, bindings.ValidUntil)
	defer finish()
	arguments := directorySourceReadArguments(native, bindings, observation.admission)
	revision := strconv.FormatUint(l.cursor.source.epoch.Revision, 10)
	if err := recheckDirectoryUserInventoryPage(ctx, native, observation, arguments, revision); err != nil {
		return DirectorySourceEpoch{}, err
	}
	return l.cursor.source.epoch, nil
}

func (l DirectoryGroupPreviewReadLens) original(ctx context.Context) (DirectorySourceObservation, error) {
	if l.owner == nil || l.owner.native == nil || ctx == nil || ctx.Err() != nil {
		return DirectorySourceObservation{}, identity.ForbiddenError{}
	}
	if l.terminal {
		return (DirectoryUserInventoryTerminal{source: l.cursor.source}).restore(l.owner.native)
	}
	return l.cursor.source.restore(l.owner.native)
}

func (DirectoryGroupPreviewReadLens) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimpostgres.DirectoryGroupPreviewReadLens(redacted)"))
}

// MarshalJSON prevents serialization of retained original source authority.
func (DirectoryGroupPreviewReadLens) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText prevents serialization of retained original source authority.
func (DirectoryGroupPreviewReadLens) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
