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

const managedUpdateAction = "identity.scim.connection-update"
const managedUpdateMaximumInput = 16384

type managedUpdateInput struct {
	CommandID        identity.CommandID
	Scope            scim.ConnectionScope
	ExpectedVersion  uint64
	Previous         managedRotateBinding
	Mappings         []byte
	SuccessorProfile [32]byte
	At               time.Time
	Authority        managedCreateAuthority
}

type managedUpdatePhase struct {
	service        *ManagedConnectionService
	writer         *managedConnectionWriter
	request        ConnectionUpdateRequest
	admin          managedAdmin
	view           organization.View
	mappings       []byte
	registry       *kernel.ContributorRegistry
	input          managedUpdateInput
	command        identity.Command
	effect         [32]byte
	source         *Service
	successor      *Service
	prepared       identity.CommandID
	applied        bool
	preparationErr error
	cookie         *managedUpdateCookieAuthority
}

func (*managedUpdatePhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "scim/postgres", ContractID: "identity.scim.managed-update", Version: 1}
}

func (*managedUpdatePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{managedUpdateOperation()}
}

func managedUpdateOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "scim", OperationID: managedUpdateAction, SchemaID: managedUpdateAction + ".managed-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func (p *managedUpdatePhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: managedUpdateOperation()}
}

func (p *managedUpdatePhase) lifecycle() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: "identity.scim.connection_updated.v1", BeforeVersion: p.input.ExpectedVersion, AfterVersion: p.input.ExpectedVersion + 1}
}

func (p *managedUpdatePhase) caller(resourceType, target string) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(p.service.config.PolicyVersion), Request: authorization.Request{
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(p.admin.user)}, Action: managedUpdateAction,
		Resource: authorization.Resource{Type: authorization.ResourceType(resourceType), ID: authorization.ResourceID(target)}, Tenant: authorization.TenantID(p.admin.tenant), Environment: authorization.Environment{Time: time.Now().UTC()},
	}}
}

func (p *managedUpdatePhase) compose() (*kernel.Coordinator, error) {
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
	coordinator.LeaseDuration = time.Minute
	return kernel.NewCoordinatorWithRequestKeys(p.service.pool, p.registry, coordinator, p.writer.keys)
}

func (p *managedUpdatePhase) inputContext(b kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	if b.Namespace != p.writer.keys.Namespace || b.Feature != p.registration() || b.Scope.ActorID != identity.ActorID(p.admin.user) || b.Scope.ActorKind != authorization.SubjectUser || b.Scope.TenantID != p.admin.tenant || b.Scope.Method != "POST" || b.Scope.RouteID != managedUpdateAction || b.PolicyVersion != p.service.config.PolicyVersion || b.IntentDigest == ([32]byte{}) || b.Admission.FingerprintKeyVersion == 0 {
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
	return envelope.NewContext(map[string]string{"profile": "scim-managed-update-input-v1", "binding": base64.RawURLEncoding.EncodeToString(hash[:])})
}

func (p *managedUpdatePhase) PrepareRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, _ identity.RequestIntent) (wire []byte, err error) {
	defer func() { p.preparationErr = err }()
	aad, err := p.inputContext(b)
	if err != nil {
		return nil, err
	}
	x := managedUpdateInput{CommandID: b.Admission.CommandID, Scope: scim.ConnectionScope{TenantID: p.admin.tenant, OrganizationID: p.request.OrganizationID, ProviderID: p.request.ProviderID, ProviderConnectionID: p.request.ConnectionID}, ExpectedVersion: p.request.ExpectedVersion}
	var provider scim.ProviderID
	var digest, profile, effect []byte
	var policy, epoch, orgCredential string
	err = p.service.pool.Raw().QueryRow(ctx, managedRotatePreparationSQL, string(x.Scope.TenantID), string(x.Scope.OrganizationID), string(x.Scope.ProviderConnectionID), strconv.FormatUint(x.ExpectedVersion, 10)).Scan(&provider, &x.Mappings, &policy, &x.Previous.Credential, &digest, &profile, &x.Previous.Expiry, &epoch, &orgCredential, &x.Previous.CommandID, &effect)
	if err != nil {
		return nil, managedConnectionReadError(ctx, err)
	}
	if provider != x.Scope.ProviderID {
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
	previousMappings, err := decodeManagedMappings(x.Mappings, p.service.config.Limits)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	source, err := p.writer.provisionedVersionService(p.service.pool, x.Scope, x.Previous.Credential, x.Previous.Digest, x.Previous.Expiry, previousMappings, x.ExpectedVersion)
	if err != nil || source.profile != x.Previous.Profile {
		return nil, identity.ForbiddenError{}
	}
	successor, err := p.writer.provisionedVersionService(p.service.pool, x.Scope, x.Previous.Credential, x.Previous.Digest, x.Previous.Expiry, p.request.Mappings, x.ExpectedVersion+1)
	if err != nil {
		return nil, err
	}
	x.SuccessorProfile = successor.profile
	x.Authority, err = captureManagedCreateAuthority(ctx, source, p.admin, p.view)
	if err != nil {
		return nil, err
	}
	x.At = time.Now().UTC().Truncate(time.Microsecond)
	if err := requireManagedTokenRevokeFreshness(p.admin, x.At); err != nil {
		return nil, err
	}
	if !x.At.Before(x.Previous.Expiry) || x.Previous.ProvisioningEpoch != x.Authority.ProvisioningEpoch || x.Previous.OrganizationCredentialVersion != x.Authority.Organization.CredentialVersion {
		return nil, identity.ForbiddenError{}
	}
	plain, err := json.Marshal(x)
	if err != nil || len(plain) > managedUpdateMaximumInput {
		return nil, identity.UnavailableError{}
	}
	defer clear(plain)
	sealed, err := p.writer.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: p.writer.config.Provisioning.ActiveEnvelopeKeyID, Context: aad})
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	wire, err = sealed.MarshalBinary()
	if err != nil || len(wire) > managedUpdateMaximumInput+4096 {
		return nil, identity.UnavailableError{}
	}
	p.prepared = x.CommandID
	return wire, nil
}

func (p *managedUpdatePhase) openInput(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (managedUpdateInput, error) {
	bad := func() (managedUpdateInput, error) { return managedUpdateInput{}, identity.UnavailableError{} }
	aad, err := p.inputContext(b)
	if err != nil || len(wire) == 0 || len(wire) > managedUpdateMaximumInput+4096 {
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
	var x managedUpdateInput
	if len(plain) > managedUpdateMaximumInput || json.Unmarshal(plain, &x) != nil {
		return bad()
	}
	canonical, err := json.Marshal(x)
	defer clear(canonical)
	wantedScope := scim.ConnectionScope{TenantID: p.admin.tenant, OrganizationID: p.request.OrganizationID, ProviderID: p.request.ProviderID, ProviderConnectionID: p.request.ConnectionID}
	if err != nil || !bytes.Equal(plain, canonical) || x.CommandID != b.Admission.CommandID || x.Scope != wantedScope || x.ExpectedVersion != p.request.ExpectedVersion || !managedBearerInputsValid(x.Scope, x.Previous.Credential, p.writer.config.CredentialKey) || x.Previous.Digest == ([32]byte{}) || x.Previous.Profile == ([32]byte{}) || x.Previous.Effect == ([32]byte{}) || x.SuccessorProfile == ([32]byte{}) || x.Previous.ProvisioningEpoch == 0 || x.Previous.OrganizationCredentialVersion == 0 || x.At.IsZero() || !x.Previous.Expiry.After(x.At) || !x.Authority.ValidUntil.After(x.At) {
		return bad()
	}
	if _, err := identity.ParseCommandID(string(x.Previous.CommandID)); err != nil {
		return bad()
	}
	return x, nil
}

func (p *managedUpdatePhase) RestoreRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	x, err := p.openInput(ctx, b, wire)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	return p.binding(x), nil
}

func (p *managedUpdatePhase) binding(x managedUpdateInput) identity.CommandBinding {
	op := managedUpdateOperation()
	return identity.CommandBinding{CommandID: x.CommandID, TenantID: x.Scope.TenantID, UserID: p.admin.user, ActorID: identity.ActorID(p.admin.user), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: p.writer.config.Provisioning.PolicyID, PolicyVersion: p.service.config.PolicyVersion, CorrelationID: string(x.CommandID), RecordID: string(x.Scope.ProviderConnectionID)}
}

func (p *managedUpdatePhase) acceptInput(x managedUpdateInput) error {
	previousMappings, err := decodeManagedMappings(x.Mappings, p.service.config.Limits)
	if err != nil {
		return identity.UnavailableError{}
	}
	p.source, err = p.writer.provisionedVersionService(p.service.pool, x.Scope, x.Previous.Credential, x.Previous.Digest, x.Previous.Expiry, previousMappings, x.ExpectedVersion)
	if err != nil || p.source.profile != x.Previous.Profile {
		return identity.UnavailableError{}
	}
	p.successor, err = p.writer.provisionedVersionService(p.service.pool, x.Scope, x.Previous.Credential, x.Previous.Digest, x.Previous.Expiry, p.request.Mappings, x.ExpectedVersion+1)
	if err != nil || p.successor.profile != x.SuccessorProfile {
		return identity.UnavailableError{}
	}
	frame, err := json.Marshal(x)
	if err != nil {
		return identity.UnavailableError{}
	}
	p.effect = sha256.Sum256(frame)
	clear(frame)
	p.input = x
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding(x), Operation: managedUpdateOperation(), Fields: []identity.FeatureField{{Name: "scim.managed-update-original", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: p.effect[:]}}}})
	return err
}

func (p *managedUpdatePhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if command == (identity.Command{}) || command != p.command || plan.Feature == nil || *plan.Feature != p.registration() || plan.SubjectType != managedCreateSubject || plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle() || len(plan.Audits) != 1 || plan.Audits[0].EventType != managedUpdateAction || !plan.Audits[0].Required {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *managedUpdatePhase) plan(coordinator *kernel.Coordinator) (kernel.CommandPlan, error) {
	b, op := p.binding(p.input), managedUpdateOperation()
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, identity.UnavailableError{}
	}
	lifecycle := p.lifecycle()
	record, err := builder.Build(audit.RecordInput{OccurredAt: p.input.At, Action: managedUpdateAction, Outcome: audit.OutcomeSucceeded,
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
	return coordinator.PrepareCommandPlan(b, p.command, kernel.CommandPlan{Contributors: p.registry.Descriptors(), Feature: &registration, SubjectType: managedCreateSubject, Lifecycle: &lifecycle, Audits: []kernel.AuditPlan{{EventType: managedUpdateAction, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}})
}
