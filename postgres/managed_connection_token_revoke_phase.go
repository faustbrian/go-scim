package scimpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

const managedTokenRevokeAction = "identity.scim.connection-token-revoke" // #nosec G101 -- authorization action name, not a credential.
const managedTokenRevokeAuditAction = "identity.scim.revoke_token"       // #nosec G101 -- audit action name, not a credential.
const managedTokenRevokeMaximumInput = 16384

// The original has no bearer material. The predecessor binding is the same
// exact row incarnation used by rotation, not a new credential authority owner.
type managedTokenRevokeInput struct {
	CommandID       identity.CommandID
	Scope           scim.ConnectionScope
	ExpectedVersion uint64
	Previous        managedRotateBinding
	Mappings        []byte
	At              time.Time
	Authority       managedCreateAuthority
}

type managedTokenRevokePhase struct {
	service        *ManagedConnectionService
	writer         *managedConnectionWriter
	request        ConnectionTokenRevokePreparationRequest
	admin          managedAdmin
	view           organization.View
	cookie         *managedCookieAuthority
	keys           kernel.RequestKeyConfig
	registry       *kernel.ContributorRegistry
	input          managedTokenRevokeInput
	command        identity.Command
	effect         [32]byte
	source         *Service
	applied        bool
	preparationErr error
}

func (*managedTokenRevokePhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "scim/postgres", ContractID: "identity.scim.managed-token-revoke", Version: 1}
}

func (*managedTokenRevokePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{managedTokenRevokeOperation()}
}

func managedTokenRevokeOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "scim", OperationID: managedTokenRevokeAction, SchemaID: managedTokenRevokeAction + ".managed-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func (p *managedTokenRevokePhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: managedTokenRevokeOperation()}
}

func (p *managedTokenRevokePhase) lifecycle() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: "scim_connection.token_revoked.v1", BeforeVersion: p.input.ExpectedVersion, AfterVersion: p.input.ExpectedVersion + 1}
}

func (p *managedTokenRevokePhase) caller(resourceType, target string) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(p.service.config.PolicyVersion), Request: authorization.Request{
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(p.admin.user)}, Action: managedTokenRevokeAction,
		Resource: authorization.Resource{Type: authorization.ResourceType(resourceType), ID: authorization.ResourceID(target)}, Tenant: authorization.TenantID(p.admin.tenant), Environment: authorization.Environment{Time: time.Now().UTC()},
	}}
}

func (s *ManagedConnectionService) prepareManagedTokenRevokeCall(ctx context.Context, request ConnectionTokenRevokePreparationRequest, cookie *managedCookieAuthority) (*managedTokenRevokePhase, *kernel.Coordinator, kernel.RequestKeyScope, kernel.CanonicalRequestKey, identity.RequestIntent, error) {
	bad := func(err error) (*managedTokenRevokePhase, *kernel.Coordinator, kernel.RequestKeyScope, kernel.CanonicalRequestKey, identity.RequestIntent, error) {
		return nil, nil, kernel.RequestKeyScope{}, kernel.CanonicalRequestKey{}, identity.RequestIntent{}, err
	}
	admin, view, err := s.managedTokenRevokeAdmin(ctx, request, cookie)
	if err != nil {
		return bad(err)
	}
	writer := s.writer()
	p := &managedTokenRevokePhase{service: s, writer: writer, request: request, admin: admin, view: view, keys: writer.keys, cookie: cookie}
	namespace := sha256.Sum256([]byte("scim-managed-token-revoke-v1\x00" + p.keys.Namespace))
	p.keys.Namespace = "scim-token-revoke-" + base64.RawURLEncoding.EncodeToString(namespace[:])
	coordinator, err := p.compose()
	if err != nil {
		return bad(identity.UnavailableError{})
	}
	fields := []identity.FeatureField{
		{Name: "connection", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(request.ConnectionID)}},
		{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: request.ExpectedVersion}},
		{Name: "token", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(request.TokenID)}},
		{Name: "configuration", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: writer.config.Provisioning.ConfigurationID}},
	}
	// Keep the bearer intent bytes and canonical target selector unchanged.
	// A cookie caller cannot recover the other transport's retained original.
	if cookie != nil {
		fields = append(fields, identity.FeatureField{Name: "transport", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "cookie"}})
	}
	intent, err := identity.NewRequestIntent(fields)
	if err != nil {
		return bad(err)
	}
	selectorWire, err := json.Marshal(struct {
		Connection scim.ConnectionID
		Version    uint64
		Token      scim.TokenID
	}{request.ConnectionID, request.ExpectedVersion, request.TokenID})
	if err != nil {
		return bad(identity.UnavailableError{})
	}
	selector, err := kernel.NewCanonicalRequestKey(selectorWire)
	clear(selectorWire)
	if err != nil {
		return bad(err)
	}
	scope := kernel.RequestKeyScope{TenantID: admin.tenant, ActorID: identity.ActorID(admin.user), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: managedTokenRevokeAction}
	return p, coordinator, scope, selector, intent, nil
}

func (p *managedTokenRevokePhase) compose() (*kernel.Coordinator, error) {
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, err
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, err
	}
	p.registry, err = kernel.NewContributorRegistry([]kernel.Contributor{p.writer.directory, audits, outbox, p})
	if err != nil {
		return nil, err
	}
	coordinator := p.writer.coordinator
	// Match managed rotation: a reservation outlives the original <=20-second
	// authority and cannot renew it by taking over a shorter provisioning lease.
	coordinator.LeaseDuration = time.Minute
	return kernel.NewCoordinatorWithCanonicalPostRequestKeys(p.service.pool, p.registry, coordinator, p.keys)
}

func (p *managedTokenRevokePhase) inputContext(b kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	if b.Namespace != p.keys.Namespace || b.Feature != p.registration() || b.Scope.ActorID != identity.ActorID(p.admin.user) || b.Scope.ActorKind != authorization.SubjectUser || b.Scope.TenantID != p.admin.tenant || b.Scope.Method != "POST" || b.Scope.RouteID != managedTokenRevokeAction || b.PolicyVersion != p.service.config.PolicyVersion || b.IntentDigest == ([32]byte{}) || b.Admission.FingerprintKeyVersion == 0 {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(string(b.Admission.CommandID)); err != nil {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	frame, err := json.Marshal(struct {
		Namespace, Method, Route, Tenant, Actor, Command, Configuration string
		Policy                                                          uint64
		KeyVersion                                                      uint32
		Intent                                                          [32]byte
	}{b.Namespace, b.Scope.Method, b.Scope.RouteID, string(b.Scope.TenantID), string(b.Scope.ActorID), string(b.Admission.CommandID), p.writer.config.Provisioning.ConfigurationID, b.PolicyVersion, b.Admission.FingerprintKeyVersion, b.IntentDigest})
	if err != nil {
		return envelope.Context{}, identity.UnavailableError{}
	}
	hash := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": "scim-managed-token-revoke-input-v1", "binding": base64.RawURLEncoding.EncodeToString(hash[:])})
}

func (p *managedTokenRevokePhase) PrepareRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, _ identity.RequestIntent) (wire []byte, err error) {
	defer func() { p.preparationErr = err }()
	aad, err := p.inputContext(b)
	if err != nil {
		return nil, err
	}
	x := managedTokenRevokeInput{CommandID: b.Admission.CommandID, Scope: scim.ConnectionScope{TenantID: p.admin.tenant, OrganizationID: p.view.Organization.ID, ProviderConnectionID: p.request.ConnectionID}, ExpectedVersion: p.request.ExpectedVersion}
	var digest, profile, effect []byte
	var policy, epoch, orgCredential string
	// Reuse the current managed predecessor projection, including its exact
	// version. Configured/static credentials cannot enter this operation.
	err = p.service.pool.Raw().QueryRow(ctx, managedRotatePreparationSQL, string(x.Scope.TenantID), string(x.Scope.OrganizationID), string(x.Scope.ProviderConnectionID), strconv.FormatUint(x.ExpectedVersion, 10)).Scan(&x.Scope.ProviderID, &x.Mappings, &policy, &x.Previous.Credential, &digest, &profile, &x.Previous.Expiry, &epoch, &orgCredential, &x.Previous.CommandID, &effect)
	if err != nil {
		return nil, managedConnectionReadError(ctx, err)
	}
	if x.Previous.Credential != identity.SubjectID(p.request.TokenID) {
		return nil, identity.ConflictError{}
	}
	x.Previous.ProvisioningEpoch, err = strconv.ParseUint(epoch, 10, 64)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	x.Previous.OrganizationCredentialVersion, err = strconv.ParseUint(orgCredential, 10, 64)
	if err != nil || len(digest) != 32 || len(profile) != 32 || len(effect) != 32 || policy != managedRemoveMembership {
		return nil, identity.UnavailableError{}
	}
	x.Previous.Digest, x.Previous.Profile, x.Previous.Effect = [32]byte(digest), [32]byte(profile), [32]byte(effect)
	mappings, err := decodeManagedMappings(x.Mappings, p.service.config.Limits)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	source, err := p.writer.provisionedVersionService(p.service.pool, x.Scope, x.Previous.Credential, x.Previous.Digest, x.Previous.Expiry, mappings, x.ExpectedVersion)
	if err != nil || source.profile != x.Previous.Profile {
		return nil, identity.ForbiddenError{}
	}
	x.Authority, err = captureManagedCreateAuthority(ctx, source, p.admin, p.view)
	if err != nil {
		return nil, err
	}
	x.At = time.Now().UTC().Truncate(time.Microsecond)
	if err := requireManagedTokenRevokeFreshness(p.admin, x.At); err != nil {
		return nil, err
	}
	plain, err := json.Marshal(x)
	if err != nil || len(plain) > managedTokenRevokeMaximumInput {
		return nil, identity.UnavailableError{}
	}
	defer clear(plain)
	sealed, err := p.writer.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: p.writer.config.Provisioning.ActiveEnvelopeKeyID, Context: aad})
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	wire, err = sealed.MarshalBinary()
	if err != nil || len(wire) > managedTokenRevokeMaximumInput+4096 {
		return nil, identity.UnavailableError{}
	}
	return wire, nil
}

func (p *managedTokenRevokePhase) openInput(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (managedTokenRevokeInput, error) {
	bad := func() (managedTokenRevokeInput, error) { return managedTokenRevokeInput{}, identity.UnavailableError{} }
	aad, err := p.inputContext(b)
	if err != nil || len(wire) == 0 || len(wire) > managedTokenRevokeMaximumInput+4096 {
		return bad()
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return bad()
	}
	plain, err := p.writer.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		return bad()
	}
	defer clear(plain)
	var x managedTokenRevokeInput
	if len(plain) > managedTokenRevokeMaximumInput || json.Unmarshal(plain, &x) != nil {
		return bad()
	}
	canonical, err := json.Marshal(x)
	defer clear(canonical)
	if err != nil || !bytes.Equal(plain, canonical) || x.CommandID != b.Admission.CommandID || x.Scope.TenantID != p.admin.tenant || x.Scope.OrganizationID != p.view.Organization.ID || x.Scope.ProviderConnectionID != p.request.ConnectionID || x.ExpectedVersion != p.request.ExpectedVersion || x.Previous.Credential != identity.SubjectID(p.request.TokenID) || !managedBearerInputsValid(x.Scope, x.Previous.Credential, p.writer.config.CredentialKey) || x.Previous.Digest == ([32]byte{}) || x.Previous.Profile == ([32]byte{}) || x.Previous.Effect == ([32]byte{}) || x.Previous.ProvisioningEpoch == 0 || x.Previous.OrganizationCredentialVersion == 0 || x.Previous.Expiry.IsZero() || x.At.IsZero() || !x.Authority.ValidUntil.After(x.At) {
		return bad()
	}
	if _, err := identity.ParseCommandID(string(x.Previous.CommandID)); err != nil {
		return bad()
	}
	return x, nil
}

func (p *managedTokenRevokePhase) RestoreRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	x, err := p.openInput(ctx, b, wire)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	return p.binding(x), nil
}

func (p *managedTokenRevokePhase) binding(x managedTokenRevokeInput) identity.CommandBinding {
	op := managedTokenRevokeOperation()
	return identity.CommandBinding{CommandID: x.CommandID, TenantID: x.Scope.TenantID, UserID: p.admin.user, ActorID: identity.ActorID(p.admin.user), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: p.writer.config.Provisioning.PolicyID, PolicyVersion: p.service.config.PolicyVersion, CorrelationID: string(x.CommandID), RecordID: string(x.Scope.ProviderConnectionID)}
}

func (p *managedTokenRevokePhase) originalCommand(x managedTokenRevokeInput) (identity.Command, error) {
	frame, err := json.Marshal(x)
	if err != nil {
		return identity.Command{}, identity.UnavailableError{}
	}
	effect := sha256.Sum256(frame)
	clear(frame)
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding(x), Operation: managedTokenRevokeOperation(), Fields: []identity.FeatureField{{Name: "scim.managed-token-revoke-original", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: effect[:]}}}})
}

func (p *managedTokenRevokePhase) acceptCommand(x managedTokenRevokeInput, command identity.Command) error {
	original, err := p.originalCommand(x)
	if err != nil {
		return err
	}
	wanted, _ := original.Feature()
	provided, ok := command.Feature()
	if !ok || provided.Binding != wanted.Binding || provided.Operation != wanted.Operation || len(provided.Fields) != 1 || provided.Fields[0].Name != wanted.Fields[0].Name || provided.Fields[0].Value.Kind != identity.FeatureBytes || !bytes.Equal(provided.Fields[0].Value.Bytes, wanted.Fields[0].Value.Bytes) {
		return identity.ConflictError{}
	}
	mappings, err := decodeManagedMappings(x.Mappings, p.service.config.Limits)
	if err != nil {
		return identity.UnavailableError{}
	}
	source, err := p.writer.provisionedVersionService(p.service.pool, x.Scope, x.Previous.Credential, x.Previous.Digest, x.Previous.Expiry, mappings, x.ExpectedVersion)
	if err != nil || source.profile != x.Previous.Profile {
		return identity.UnavailableError{}
	}
	p.input, p.command, p.source = x, command, source
	copy(p.effect[:], wanted.Fields[0].Value.Bytes)
	return nil
}

func (p *managedTokenRevokePhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if command == (identity.Command{}) || command != p.command || plan.Feature == nil || *plan.Feature != p.registration() || plan.SubjectType != managedCreateSubject || plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle() || len(plan.Audits) != 1 || plan.Audits[0].EventType != managedTokenRevokeAuditAction || !plan.Audits[0].Required {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *managedTokenRevokePhase) plan(coordinator *kernel.Coordinator) (kernel.CommandPlan, error) {
	b, op := p.binding(p.input), managedTokenRevokeOperation()
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, identity.UnavailableError{}
	}
	lifecycle := p.lifecycle()
	record, err := builder.Build(audit.RecordInput{OccurredAt: p.input.At, Action: managedTokenRevokeAuditAction, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: managedCreateSubject, ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": managedCreateSubject, "aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(lifecycle.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(lifecycle.AfterVersion, 10), "retention.class": "protected"},
	})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, managedCreateSubject, record)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	registration := p.registration()
	return coordinator.PrepareCommandPlan(b, p.command, kernel.CommandPlan{Contributors: p.registry.Descriptors(), Feature: &registration, SubjectType: managedCreateSubject, Lifecycle: &lifecycle, Audits: []kernel.AuditPlan{{EventType: managedTokenRevokeAuditAction, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}})
}
