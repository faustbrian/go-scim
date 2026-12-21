package scimpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	scim "github.com/faustbrian/go-scim"
)

// NewManagedConnectionCookieMembershipWithdrawalReconciler explicitly selects
// one closed native membership-withdrawal Apply profile. It snapshots synchronizer
// keys without IO and owns no service or pool
// lifetime. Existing callers of NewManagedConnectionCookieReconciler stay dry-run
// only. This constructor does not mount HTTP or advertise general reconciliation.
//
// Only Apply and limit one are accepted. A returned User continuation may select
// the next independently admitted command; dry-run and Group cursors cannot.
// There is no fallback to another mode or native request-key namespace under
// the original key. Its sole selected next User must be inactive or deleted,
// with an active exact current-incarnation
// source contribution and RemoveMembership policy. Other plans reject without
// inferred repairs; there is no Group, identity-state, creation or
// cross-child fallback. Membership source/effect history must be installed before
// selection, including ManagedSCIMReconcileWithdrawalEffectMigrationSource.
//
// Preparation never acknowledges a withdrawal. The public Apply result reports
// Remove=1 only after the actual native child committed and current original
// human/session/source authority permits disclosure. Unknown or denied outcomes
// return no successful result. Repeat the original request/key unchanged to
// recover the same parent and child; no fresh plan or authority is substituted.
// Remove counts that source contribution, not identity deletion or removal of
// effective membership when another contribution remains active.
// The original bounded page retains whether another User followed it; only its
// committed child permits returning that continuation. A next page needs a new
// request key and fresh native owner authority. This is a live keyset walk, not
// an immutable whole-connection snapshot: no Group scan or skip over unsupported
// User states occurs. Original retries do not adopt later owner-version changes.
func NewManagedConnectionCookieMembershipWithdrawalReconciler(service *ManagedConnectionService, keys []session.CSRFKey) (*ManagedConnectionCookieReconciler, error) {
	reconciler, err := NewManagedConnectionCookieReconciler(service, keys)
	if err != nil {
		return nil, err
	}
	reconciler.membershipWithdrawal = true
	return reconciler, nil
}

func (r *ManagedConnectionCookieReconciler) applyMembershipWithdrawal(ctx context.Context, request managedReconcileRequest, cookie *managedCookieAuthority) (scim.ConnectionReconcileResult, error) {
	preparation, err := r.service.prepareOriginalWithdrawalCookie(ctx, request, cookie)
	if err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	original, err := preparation.withdrawalOriginal()
	if err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	child, err := newManagedReconcileWithdrawalPhase(preparation.parent, original)
	if err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	receipt, err := child.execute(ctx)
	if err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	if receipt.Validate() != nil || receipt.Binding != child.binding() || receipt.Outcome != identity.CommitOutcomeCommitted ||
		receipt.Feature == nil || receipt.Feature.Operation != managedReconcileWithdrawalRegistration().Operation ||
		receipt.Feature.BeforeVersion != original.ContributionVersion || receipt.Feature.AfterVersion != original.ContributionVersion+1 {
		return scim.ConnectionReconcileResult{}, identity.UnknownCommitError{CommandID: original.CommandID}
	}
	successor, err := r.service.organizations.RecoverSCIMManagedReconcileWithdrawalSuccessor(ctx, child.update, receipt)
	if err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	// This fresh call still holds its pre-child view. Only the exact native
	// child's atomic effect may bridge that version for current disclosure.
	// Keep the sealed original and the parent's retained runtime view unchanged.
	disclosure := *preparation.parent
	disclosure.view.Organization.Version = successor.Version
	if err := disclosure.requireOriginalDisclosureAuthority(ctx); err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	result := scim.ConnectionReconcileResult{
		Scope: original.Scope, ConnectionVersion: original.ConnectionVersion,
		Mode: scim.ConnectionReconcileApply, Examined: 1,
		Counts: scim.ConnectionReconcileCounts{Remove: 1},
	}
	if original.NextAfter != "" {
		result.NextCursor = encodeManagedReconcileCursor(original.Scope, request.selector, preparation.parent.input.Configuration,
			preparation.parent.input.Limits, managedReconcilePosition{resourceType: "User", after: original.NextAfter}, r.service.config.CursorKey)
		if result.NextCursor == "" {
			return scim.ConnectionReconcileResult{}, identity.UnavailableError{}
		}
	}
	if result.Validate(request.selector, r.service.config.Limits) != nil {
		return scim.ConnectionReconcileResult{}, identity.UnavailableError{}
	}
	return result, nil
}
