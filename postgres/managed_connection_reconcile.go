package scimpostgres

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

// ManagedConnectionCookieReconciler borrows the native managed connection
// service and snapshots dedicated synchronizer keys. Rate-actor resolution is
// current cookie authentication only; it confers no reconciliation permission,
// result custody or execution capability. It starts no goroutines and owns no
// pool or service lifetime. Zero is invalid.
type ManagedConnectionCookieReconciler struct {
	service              *ManagedConnectionService
	keys                 []session.CSRFKey
	membershipWithdrawal bool
	group                *managedReconcileGroupPolicy
	groupWithdrawal      *managedReconcileGroupApplyPolicy
	groupRepair          *managedReconcileGroupRepairPolicy
}

// ConnectionReconcileCookie uses the protected, credential-free dry-run profile
// by default, under the existing native request-key, command, audit and Work
// owners. That profile selects active managed connections and limits up to 128.
// Exact retries recover the original before reading fresh resource projections;
// changed selectors conflict. The dry-run applies no repair, connection version
// change or lifecycle event. Unknown outcomes never return a successful result.
// Fresh original-cookie org:scim-reconcile authority and the stored synchronizer
// are required before admission, within Work, and before disclosure.
// NewManagedConnectionCookieMembershipWithdrawalReconciler instead selects one
// separately admitted native withdrawal for Apply, with limit one and an optional
// User continuation from a committed page of that same Apply profile.
// That constructor rejects other modes; the ordinary one remains dry-run only.
func (r *ManagedConnectionCookieReconciler) ConnectionReconcileCookie(ctx context.Context, auth organization.Authentication, token session.CSRFToken, key identity.IdempotencyKey, selector scim.ConnectionReconcileRequest) (scim.ConnectionReconcileResult, error) {
	if r == nil || r.service == nil || ctx == nil {
		return scim.ConnectionReconcileResult{}, ErrInvalidConfiguration
	}
	ctx, cancel := context.WithTimeout(ctx, r.service.config.MaximumDuration)
	defer cancel()
	request := managedReconcileRequest{auth: auth, selector: selector, key: key}
	cookie := &managedCookieAuthority{token: token, keys: r.keys}
	if r.groupRepair != nil {
		return r.applyGroupMembershipRepair(ctx, request, cookie)
	}
	if r.groupWithdrawal != nil {
		return r.applyGroupMembershipWithdrawal(ctx, request, cookie)
	}
	if r.membershipWithdrawal {
		if selector.Mode != scim.ConnectionReconcileApply {
			return scim.ConnectionReconcileResult{}, identity.InvalidInputError{Field: "connection_reconciliation"}
		}
		return r.applyMembershipWithdrawal(ctx, request, cookie)
	}
	p, scope, intent, err := r.service.prepareManagedReconcileCookieCallGroup(ctx, request, cookie, r.group)
	if err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	coordinator, err := p.compose()
	if err != nil {
		return scim.ConnectionReconcileResult{}, identity.UnavailableError{}
	}
	b, wire, err := coordinator.ResolvePreparedRequestKey(ctx, scope, key, intent, p.caller("identity.request-admission", managedReconcileAction), p.registration(), p)
	defer clear(wire)
	if err != nil {
		if p.preparationErr != nil {
			err = p.preparationErr
		}
		return scim.ConnectionReconcileResult{}, err
	}
	x, err := p.openInput(ctx, b, wire)
	if err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	if err := p.acceptInput(x); err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	if err := p.requireOriginalDisclosureAuthority(ctx); err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	if p.prepared == x.CommandID {
		err = p.execute(ctx, coordinator)
	} else {
		query, queryErr := p.recoveryQuery()
		if queryErr != nil {
			return scim.ConnectionReconcileResult{}, queryErr
		}
		result, recoveryErr := coordinator.RecoverPreparedFeatureCommand(ctx, query, p.caller("identity.user", string(p.admin.user)), p.registration(), p)
		err = recoveryErr
		if err == nil && result.Outcome != identity.CommitOutcomeCommitted {
			err = identity.UnknownCommitError{CommandID: x.CommandID}
		}
	}
	if err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	if err := p.requireOriginalDisclosureAuthority(ctx); err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	result, err := p.readCommittedResult(ctx)
	if err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	if err := p.requireOriginalDisclosureAuthority(ctx); err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	return result, nil
}

// NewManagedConnectionCookieReconciler snapshots 1..64 uniquely versioned
// synchronizer keys without IO. The stored session chooses its exact key
// version; callers must retain that key for the session's supported lifetime.
// Install ManagedConnectionReconcileResultMigrationSource after the existing
// identity command and managed connection history before selecting this owner.
// The selected User/Group and source-attribution reads also require the existing
// GroupsMigrationSource and organization/postgres DirectoryMembershipMigrationSource.
func NewManagedConnectionCookieReconciler(service *ManagedConnectionService, keys []session.CSRFKey) (*ManagedConnectionCookieReconciler, error) {
	retained, err := snapshotManagedCookieKeys(service, keys)
	if err != nil {
		return nil, err
	}
	return &ManagedConnectionCookieReconciler{service: service, keys: retained}, nil
}

// ConnectionReconcileCookieRateActor authenticates the current native cookie,
// freshness and stored synchronizer before returning its exact tenant actor.
// It performs no target read, organization permission, request-key admission,
// command, journal or result operation. Execution must independently repeat
// the applicable authority checks.
func (r *ManagedConnectionCookieReconciler) ConnectionReconcileCookieRateActor(ctx context.Context, auth organization.Authentication, token session.CSRFToken) (identity.UserID, error) {
	if r == nil || r.service == nil || ctx == nil {
		return "", ErrInvalidConfiguration
	}
	return managedCookieRateActor(ctx, r.service, r.keys, auth, token)
}

// Format prevents diagnostics from traversing retained synchronizer custody.
func (ManagedConnectionCookieReconciler) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("scimpostgres.ManagedConnectionCookieReconciler(redacted)"))
}

// MarshalJSON refuses implicit export of runtime composition and key custody.
func (ManagedConnectionCookieReconciler) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
