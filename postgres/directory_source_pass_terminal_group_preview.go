package scimpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

// ContinueSealedDirectoryUserInventoryToGroupsWithPreviewReads returns the same
// first Group page as ContinueSealedDirectoryUserInventoryToGroups and a closed
// read-only lens over its original source. The lens remains available when this
// first page exhausts Groups and has no successor. It exposes no observation or
// mutation authority and renews neither the captured epoch nor its deadline.
// Native scope, authority, budget and expiry checks remain unchanged. Errors
// return a zero page and lens; byte overflow returns a zero page and a valid
// original-bound lens, matching ordinary Group continuation preview behavior.
func (s *GroupsService) ContinueSealedDirectoryUserInventoryToGroupsWithPreviewReads(ctx context.Context, retained []byte, budget scim.SnapshotBudget) (DirectoryGroupInventoryPage, DirectoryGroupPreviewReadLens, error) {
	if s == nil || s.native == nil || s.native.config == nil || ctx == nil {
		return DirectoryGroupInventoryPage{}, DirectoryGroupPreviewReadLens{}, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, s.native.config().MaximumDuration)
	defer cancel()
	terminal, err := s.openDirectoryUserInventoryTerminal(ctx, retained)
	if err != nil {
		return DirectoryGroupInventoryPage{}, DirectoryGroupPreviewReadLens{}, err
	}
	original, err := terminal.restore(s.native)
	if err != nil {
		return DirectoryGroupInventoryPage{}, DirectoryGroupPreviewReadLens{}, err
	}
	page, err := s.readDirectoryGroupInventoryPage(ctx, original, terminal.source, budget)
	if err != nil {
		return DirectoryGroupInventoryPage{}, DirectoryGroupPreviewReadLens{}, err
	}
	return page, DirectoryGroupPreviewReadLens{owner: s, cursor: DirectoryGroupInventoryPageCursor{source: terminal.source}, terminal: true}, nil
}
