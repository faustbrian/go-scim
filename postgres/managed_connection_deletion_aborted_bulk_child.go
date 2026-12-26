package scimpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// ConnectionDeletionAbortedBulkChildScope selects one retained original child
// under an exact pending deletion. Creates bind their allocated native target;
// mutations bind the target retained by the exact original command.
type ConnectionDeletionAbortedBulkChildScope ConnectionDeletionUnstartedBulkChildScope

// ConnectionDeletionAbortedBulkChildSettlement names the settled child and
// its distinct, keyed cleanup command, not the original journal result.
type ConnectionDeletionAbortedBulkChildSettlement ConnectionDeletionUnstartedBulkChildSettlement

// SettleConnectionDeletionAbortedBulkChild fails one ready acyclic child whose
// original command definitively rolled back with an untyped dependency failure.
// It leaves the original audit and result unchanged. Pending, retired and
// typed original outcomes cannot be turned into 503 here. The same attempt key
// and current original administrator session can recover the cleanup result.
// Install the same optional marker migration as for unstarted settlement.
func (s *ManagedConnectionService) SettleConnectionDeletionAbortedBulkChild(ctx context.Context,
	auth organization.Authentication, scope ConnectionDeletionAbortedBulkChildScope,
	key identity.IdempotencyKey) (ConnectionDeletionAbortedBulkChildSettlement, error) {
	result, err := s.settleConnectionDeletionBulkChild(ctx, adminDeletionCaller{auth: auth}, ConnectionDeletionUnstartedBulkChildScope(scope), key, settleAbortedChild)
	return ConnectionDeletionAbortedBulkChildSettlement(result), err
}
