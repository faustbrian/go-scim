package scimpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

// This private Apply parent retains one immutable withdrawal original. Its
// committed receipt proves preparation only, never queued or applied membership.
// Runtime composition remains private until the native closed owner is adopted.
type managedReconcileApplyPhase struct {
	service         *ManagedConnectionService
	writer          *managedConnectionWriter
	request         managedReconcileRequest
	admin           managedAdmin
	view            organization.View
	cookie          *managedCookieAuthority
	keys            kernel.RequestKeyConfig
	command         identity.Command
	registry        *kernel.ContributorRegistry
	input           managedReconcileApplyInput
	source          *Service
	prepared        identity.CommandID
	preparationErr  error
	fingerprint     [32]byte
	generation      uint64
	applied         bool
	committed       bool
	groupWithdrawal *managedReconcileGroupApplyPolicy
	groupRepair     *managedReconcileGroupRepairPolicy
}

// Prepare current authority and request-key intent without loading the current
// connection version, cursor position or resource projection. Original keyed
// input must be recovered by the existing coordinator before those fresh reads.
func (s *ManagedConnectionService) prepareManagedReconcileApplyCookieCall(ctx context.Context, request managedReconcileRequest, cookie *managedCookieAuthority) (*managedReconcileApplyPhase, kernel.RequestKeyScope, identity.RequestIntent, error) {
	return s.prepareManagedReconcileApplyCookieCallGroup(ctx, request, cookie, nil)
}

func (s *ManagedConnectionService) prepareManagedReconcileApplyCookieCallGroup(ctx context.Context, request managedReconcileRequest, cookie *managedCookieAuthority, group *managedReconcileGroupApplyPolicy) (*managedReconcileApplyPhase, kernel.RequestKeyScope, identity.RequestIntent, error) {
	return s.prepareManagedReconcileApplyCookieCallSelected(ctx, request, cookie, group, nil)
}

func (s *ManagedConnectionService) prepareManagedReconcileApplyCookieCallSelected(ctx context.Context, request managedReconcileRequest, cookie *managedCookieAuthority, group *managedReconcileGroupApplyPolicy, repair *managedReconcileGroupRepairPolicy) (*managedReconcileApplyPhase, kernel.RequestKeyScope, identity.RequestIntent, error) {
	bad := func(err error) (*managedReconcileApplyPhase, kernel.RequestKeyScope, identity.RequestIntent, error) {
		return nil, kernel.RequestKeyScope{}, identity.RequestIntent{}, err
	}
	if s == nil || s.pool == nil || s.writer == nil || ctx == nil || cookie == nil {
		return bad(ErrInvalidConfiguration)
	}
	if err := request.validate(s.config.Limits); err != nil {
		return bad(err)
	}
	if request.selector.Mode != scim.ConnectionReconcileApply || request.selector.Limit != 1 ||
		(group != nil || repair != nil) && request.selector.Cursor != "" || group != nil && repair != nil {
		return bad(identity.InvalidInputError{Field: "connection_reconciliation"})
	}
	if request.selector.Limit > maximumManagedReconcileProjectionPage || len(request.selector.Cursor) > 512 {
		return bad(identity.InvalidInputError{Field: "connection_reconciliation"})
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admin, err := s.authenticateManagedAdminTransport(ctx, request.auth, session.CredentialCookie)
	if err != nil {
		return bad(err)
	}
	if err := requireManagedTokenRevokeFreshness(admin, time.Now().UTC()); err != nil {
		return bad(err)
	}
	if err := cookie.requireCurrent(admin); err != nil {
		return bad(err)
	}
	var org organization.ID
	if err := s.pool.Raw().QueryRow(ctx, managedConnectionOrganizationSQL, string(admin.tenant), string(request.selector.ConnectionID)).Scan(&org); err != nil {
		return bad(managedConnectionReadError(ctx, err))
	}
	view, err := s.authorizeManagedAdmin(ctx, admin, org, managedReconcilePermission)
	if err != nil {
		return bad(err)
	}
	writer := s.writer()
	if writer == nil {
		return bad(ErrInvalidConfiguration)
	}
	p := &managedReconcileApplyPhase{service: s, writer: writer, request: request, admin: admin, view: view, cookie: cookie, keys: writer.keys, groupWithdrawal: group, groupRepair: repair}
	// This owner has no bearer variant. Preserve the existing request-key owner
	// while isolating its originals from every other managed cookie operation.
	namespace := sha256.Sum256([]byte("scim-managed-reconcile-apply-cookie-v1\x00" + p.keys.Namespace))
	p.keys.Namespace = "scim-reconcile-apply-cookie-" + base64.RawURLEncoding.EncodeToString(namespace[:])
	if group != nil {
		p.keys.Namespace = "scim-group-apply-cookie-" + base64.RawURLEncoding.EncodeToString(namespace[:])
	}
	if repair != nil {
		p.keys.Namespace = "scim-group-repair-cookie-" + base64.RawURLEncoding.EncodeToString(namespace[:])
	}
	intent, err := managedReconcileIntent(request.selector, org, p.configuration(), s.config.Limits)
	if err != nil {
		return bad(err)
	}
	if err := p.recheckAdmin(ctx); err != nil {
		return bad(err)
	}
	return p, p.requestScope(), intent, nil
}

func (p *managedReconcileApplyPhase) requestScope() kernel.RequestKeyScope {
	return kernel.RequestKeyScope{
		TenantID: p.admin.tenant, ActorID: identity.ActorID(p.admin.user), ActorKind: authorization.SubjectUser,
		Method: "POST", RouteID: managedReconcileApplyAction,
	}
}

func (p *managedReconcileApplyPhase) recheckAdmin(ctx context.Context) error {
	if p == nil || p.service == nil || p.cookie == nil || ctx == nil {
		return ErrInvalidConfiguration
	}
	if err := p.service.recheckManagedAdminTransport(ctx, p.request.auth, p.admin, p.view, managedReconcilePermission, session.CredentialCookie); err != nil {
		return err
	}
	if err := p.cookie.requireCurrent(p.admin); err != nil {
		return err
	}
	return requireManagedTokenRevokeFreshness(p.admin, time.Now().UTC())
}

func (p *managedReconcileApplyPhase) caller(resourceType, target string) authorization.DecisionContext {
	return authorization.DecisionContext{
		PolicyRevision: authorization.Revision(p.service.config.PolicyVersion),
		Request: authorization.Request{
			Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(p.admin.user)},
			Action:  managedReconcileApplyAction, Resource: authorization.Resource{Type: authorization.ResourceType(resourceType), ID: authorization.ResourceID(target)},
			Tenant: authorization.TenantID(p.admin.tenant), Environment: authorization.Environment{Time: time.Now().UTC()},
		},
	}
}

func (p *managedReconcileApplyPhase) recoveryQuery() (identity.RecoveryQuery, error) {
	if p == nil || p.command == (identity.Command{}) {
		return identity.RecoveryQuery{}, identity.UnavailableError{}
	}
	feature, ok := p.command.Feature()
	if !ok || feature.Operation != p.registration().Operation || feature.Binding.TenantID != p.admin.tenant ||
		feature.Binding.UserID != p.admin.user || feature.Binding.ActorID != identity.ActorID(p.admin.user) || feature.Binding.ActorKind != authorization.SubjectUser ||
		feature.Binding.RecordID != string(p.request.selector.ConnectionID) {
		return identity.RecoveryQuery{}, identity.ForbiddenError{}
	}
	b := feature.Binding
	return identity.RecoveryQuery{
		CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID,
		ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID,
	}, nil
}
