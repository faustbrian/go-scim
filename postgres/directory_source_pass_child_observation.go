package scimpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

// RestoreDirectorySourcePassChildObservation returns only the original opaque
// observation from prepared Advance custody for this configured native owner and
// the exact selected source epoch. It performs no IO, captures no fresh authority
// and preserves the original read start and deadline. Missing, foreign,
// mismatched, malformed or expired custody returns zero and an error.
//
// This restores evidence for the existing child-specific native authorization;
// it grants no permission and does not check current storage. The child's
// registered Work must still enforce its source dependency in Apply and at
// commit. After credential-changing children, first use the incumbent validated
// RecoverSealedDirectorySourcePassCursor path and prepare its returned custody;
// restoration itself never updates authority or recovers a successor.
func (s *GroupsService) RestoreDirectorySourcePassChildObservation(ctx context.Context, custody DirectorySourcePassAdvanceCustody, expected DirectorySourceEpoch) (DirectorySourceObservation, error) {
	var zero DirectorySourceObservation
	if s == nil || s.native == nil || s.native.config == nil || ctx == nil || ctx.Err() != nil || custody.observation.source != s.native {
		return zero, identity.ForbiddenError{}
	}
	if expected.Revision == 0 || custody.epoch != expected {
		return zero, identity.ForbiddenError{}
	}
	bindings, err := custody.observation.bindings(ctx)
	if err != nil {
		return zero, err
	}
	if expected.Scope != bindings.Scope || expected.ConnectionVersion != bindings.ConnectionVersion {
		return zero, identity.ForbiddenError{}
	}
	return custody.observation, nil
}
