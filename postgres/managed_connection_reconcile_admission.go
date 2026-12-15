package scimpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

const managedReconcileAction = "identity.scim.connection-reconcile"
const managedReconcilePermission authorization.Action = "org:scim-reconcile"

// Keep this input private until a real reconciliation Work and durable result
// marker exist. It is not another public connection lifecycle or permission.
type managedReconcileRequest struct {
	auth     organization.Authentication
	selector scim.ConnectionReconcileRequest
	key      identity.IdempotencyKey
}

func (r managedReconcileRequest) validate(limits scim.Limits) error {
	if r.selector.Validate(limits) != nil {
		return identity.InvalidInputError{Field: "connection_reconciliation"}
	}
	if r.key == (identity.IdempotencyKey{}) {
		return identity.InvalidInputError{Field: "idempotency_key"}
	}
	return nil
}

// This declaration does not register a participant. The eventual native owner
// must implement actual Apply, final fences and recovery before selecting it.
// A dry-run observes the current connection version rather than advancing it.
func managedReconcileRegistration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{
		Contributor: kernel.ContributorDescriptor{Owner: "scim/postgres", ContractID: "identity.scim.managed-reconcile", Version: 1},
		Operation: identity.FeatureOperation{
			Owner: "scim", OperationID: managedReconcileAction, SchemaID: managedReconcileAction + ".managed-v1", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged,
		},
	}
}

// Resolve only current administrator ownership and permission. Original keyed
// input must be recovered before preparing current projections or comparing
// their versions; this read does not admit a command, validate a continuation,
// prove the selected connection version, or freeze authority for later Work.
func (s *ManagedConnectionService) managedReconcileAdmin(ctx context.Context, request managedReconcileRequest) (managedAdmin, organization.View, error) {
	deny := func(err error) (managedAdmin, organization.View, error) {
		return managedAdmin{}, organization.View{}, err
	}
	if s == nil || s.writer == nil || ctx == nil {
		return deny(ErrInvalidConfiguration)
	}
	if err := request.validate(s.config.Limits); err != nil {
		return deny(err)
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return deny(err)
	}
	admin, err := s.authenticateManagedAdmin(ctx, request.auth)
	if err != nil {
		return deny(err)
	}
	if err := requireManagedTokenRevokeFreshness(admin, time.Now().UTC()); err != nil {
		return deny(err)
	}
	var org organization.ID
	if err := s.pool.Raw().QueryRow(ctx, managedConnectionOrganizationSQL, string(admin.tenant), string(request.selector.ConnectionID)).Scan(&org); err != nil {
		return deny(managedConnectionReadError(ctx, err))
	}
	view, err := s.authorizeManagedAdmin(ctx, admin, org, managedReconcilePermission)
	if err != nil {
		return deny(err)
	}
	if err := s.recheckManagedAdmin(ctx, request.auth, admin, view, managedReconcilePermission); err != nil {
		return deny(err)
	}
	if err := requireManagedTokenRevokeFreshness(admin, time.Now().UTC()); err != nil {
		return deny(err)
	}
	return admin, view, nil
}

func managedReconcileIntent(selector scim.ConnectionReconcileRequest, org organization.ID, configuration string, limits scim.Limits) (identity.RequestIntent, error) {
	if selector.Validate(limits) != nil || !boundedASCII(configuration, 1, 128) {
		return identity.RequestIntent{}, identity.InvalidInputError{Field: "connection_reconciliation"}
	}
	if _, err := identity.ParseSubjectID(string(org)); err != nil {
		return identity.RequestIntent{}, identity.InvalidInputError{Field: "connection_scope"}
	}
	encodedLimits, err := json.Marshal(limits)
	if err != nil {
		return identity.RequestIntent{}, identity.UnavailableError{}
	}
	plan := sha256.Sum256(encodedLimits)
	cursor := sha256.Sum256([]byte(selector.Cursor))
	return identity.NewRequestIntent([]identity.FeatureField{
		{Name: "organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(org)}},
		{Name: "connection", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(selector.ConnectionID)}},
		{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: selector.ExpectedVersion}},
		{Name: "mode", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(selector.Mode)}},
		{Name: "cursor", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: cursor[:]}},
		{Name: "cursor-bytes", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(len(selector.Cursor))}},
		{Name: "limit", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(selector.Limit)}},
		{Name: "configuration", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: configuration}},
		{Name: "effective-limits", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: plan[:]}},
	})
}

// The existing CanonicalRequestKey accepts at most 65536 bytes. Hash the exact
// bounded cursor bytes before JSON encoding: escaping a root-accepted cursor
// could exceed that bound, and JSON replacement would merge invalid UTF-8 byte
// strings. The eventual authenticated native codec must retain and compare the
// original complete selector as well. This digest neither authenticates a cursor
// nor substitutes for the coordinator's keyed canonical request identity.
func managedReconcileCanonicalBytes(selector scim.ConnectionReconcileRequest, limits scim.Limits) ([]byte, error) {
	if selector.Validate(limits) != nil {
		return nil, identity.InvalidInputError{Field: "connection_reconciliation"}
	}
	return json.Marshal(struct {
		Connection  scim.ConnectionID
		Version     uint64
		Mode        scim.ConnectionReconcileMode
		Limit       uint16
		Cursor      [32]byte
		CursorBytes int
	}{selector.ConnectionID, selector.ExpectedVersion, selector.Mode, selector.Limit, sha256.Sum256([]byte(selector.Cursor)), len(selector.Cursor)})
}

// Construct only the original command's structural public upstream shape.
// Binding must come from the existing coordinator's authenticated preparation,
// scope from the sealed native connection, and intent from its original runtime
// snapshot. Possession of this value is neither admission nor outcome evidence.
func managedReconcileOriginalCommand(binding identity.CommandBinding, scope scim.ConnectionScope, selector scim.ConnectionReconcileRequest, configuration string, limits scim.Limits) (identity.Command, error) {
	registration := managedReconcileRegistration()
	if binding.ValidateFor(registration.Operation) != nil || binding.TenantID != scope.TenantID ||
		binding.RecordID != string(scope.ProviderConnectionID) || scope.ProviderConnectionID != selector.ConnectionID ||
		binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(binding.UserID) ||
		!configuredID(string(scope.ProviderID)) {
		return identity.Command{}, identity.ForbiddenError{}
	}
	for _, id := range [...]string{string(scope.TenantID), string(binding.UserID)} {
		if _, err := identity.ParseSubjectID(id); err != nil {
			return identity.Command{}, identity.ForbiddenError{}
		}
	}
	intent, err := managedReconcileIntent(selector, scope.OrganizationID, configuration, limits)
	if err != nil {
		return identity.Command{}, err
	}
	fields, ok := intent.Fields()
	if !ok {
		return identity.Command{}, identity.UnavailableError{}
	}
	fields = append(fields, identity.FeatureField{Name: "provider", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(scope.ProviderID)}})
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: registration.Operation, Fields: fields})
}
