package scimpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

// This private, nonserializable receipt proves only native protected preparation.
// It has no queued/applied/overall-success marker. Child invocation is a separate
// explicit call and its real native command result remains the outcome owner.
type managedReconcileApplyPreparation struct{ parent *managedReconcileApplyPhase }

func (s *ManagedConnectionService) prepareOriginalWithdrawalCookie(ctx context.Context, request managedReconcileRequest, cookie *managedCookieAuthority) (managedReconcileApplyPreparation, error) {
	return s.prepareOriginalReconcileApplyCookie(ctx, request, cookie, nil)
}

func (s *ManagedConnectionService) prepareOriginalReconcileApplyCookie(ctx context.Context, request managedReconcileRequest, cookie *managedCookieAuthority, group *managedReconcileGroupApplyPolicy) (managedReconcileApplyPreparation, error) {
	return s.prepareOriginalReconcileApplyCookieSelected(ctx, request, cookie, group, nil)
}

func (s *ManagedConnectionService) prepareOriginalReconcileApplyCookieSelected(ctx context.Context, request managedReconcileRequest, cookie *managedCookieAuthority, group *managedReconcileGroupApplyPolicy, repair *managedReconcileGroupRepairPolicy) (managedReconcileApplyPreparation, error) {
	bad := func(err error) (managedReconcileApplyPreparation, error) {
		return managedReconcileApplyPreparation{}, err
	}
	if s == nil || ctx == nil {
		return bad(ErrInvalidConfiguration)
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	p, scope, intent, err := s.prepareManagedReconcileApplyCookieCallSelected(ctx, request, cookie, group, repair)
	if err != nil {
		return bad(err)
	}
	coordinator, err := p.compose()
	if err != nil {
		return bad(err)
	}
	b, wire, err := coordinator.ResolvePreparedRequestKey(ctx, scope, request.key, intent, p.caller("identity.request-admission", managedReconcileApplyAction), p.registration(), p)
	defer clear(wire)
	if err != nil {
		if p.preparationErr != nil {
			err = p.preparationErr
		}
		return bad(err)
	}
	x, err := p.openInput(ctx, b, wire)
	if err != nil {
		return bad(err)
	}
	if err = p.acceptInput(x); err != nil {
		return bad(err)
	}
	if _, err = p.requireOriginalDisclosureSessionAuthority(ctx); err != nil {
		return bad(err)
	}
	if p.prepared == x.CommandID {
		err = p.execute(ctx, coordinator)
	} else {
		query, queryErr := p.recoveryQuery()
		if queryErr != nil {
			return bad(queryErr)
		}
		terminal, recoveryErr := coordinator.RecoverPreparedFeatureCommand(ctx, query, p.caller("identity.user", string(p.admin.user)), p.registration(), p)
		err = recoveryErr
		if err == nil {
			err = p.restoreCommittedPreparation(ctx, coordinator, terminal)
		}
	}
	if err != nil {
		return bad(err)
	}
	if !p.committed {
		return bad(identity.UnknownCommitError{CommandID: x.CommandID})
	}
	if err = p.requireOriginalDisclosureAuthority(ctx); err != nil {
		return bad(err)
	}
	return managedReconcileApplyPreparation{parent: p}, nil
}

// Returning an execution copy never executes or manufactures the child's result.
// The original input remains unchanged, with the pre-admission fingerprint zero.
func (r managedReconcileApplyPreparation) withdrawalOriginal() (managedReconcileWithdrawalInput, error) {
	if r.parent == nil {
		return managedReconcileWithdrawalInput{}, identity.ForbiddenError{}
	}
	x := r.parent.input.Child
	x.Mappings = append([]byte(nil), x.Mappings...)
	x.ParentFingerprint = r.parent.fingerprint
	if err := r.parent.requireWithdrawalOriginal(x); err != nil {
		return managedReconcileWithdrawalInput{}, err
	}
	return x, nil
}
