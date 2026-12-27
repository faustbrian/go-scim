package scimpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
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
	"github.com/jackc/pgx/v5"
)

const managedDeleteAction = "identity.scim.connection-delete"
const managedDeletePermission = "org:scim-write"
const managedDeleteAudit = "identity.scim.delete_connection"
const managedDeleteEvent = "scim_connection.deletion_requested.v1"
const managedDeleteMaximumInput = 8192

type managedDeleteInput struct {
	CommandID       identity.CommandID
	CascadeID       identity.CascadeID
	Scope           scim.ConnectionScope
	ExpectedVersion uint64
	PreviousState   string
	PreviousCommand identity.CommandID
	PreviousEffect  [32]byte
	At              time.Time
	Authority       managedDeleteAuthority
}

type managedDeletePhase struct {
	service  *ManagedConnectionService
	writer   *managedConnectionWriter
	selector scim.ConnectionDeleteRequest
	admin    managedAdmin
	view     organization.View
	cookie   *managedCookieAuthority
	// actor is who admits the deletion: the administrator, or the
	// organization deletion service actor; organization is the
	// connection's organization.
	actor        connectionDeletionPrincipal
	organization organization.ID
	// provider is the exact provider scope the service actor admits; the
	// administrator's managed binding resolves it instead.
	provider       scim.ProviderID
	keys           kernel.RequestKeyConfig
	registry       *kernel.ContributorRegistry
	input          managedDeleteInput
	command        identity.Command
	effect         [32]byte
	eventID        string
	preparationErr error
}

func (p *managedDeletePhase) Descriptor() kernel.ContributorDescriptor {
	if p.organizationDeletion() {
		return kernel.SCIMConnectionOrganizationDeletionDescriptor()
	}
	return kernel.ContributorDescriptor{Owner: "scim/postgres", ContractID: "identity.scim.managed-connection-delete", Version: 1}
}

func (p *managedDeletePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.operation()}
}

func (p *managedDeletePhase) organizationDeletion() bool {
	return p.actor != nil && p.actor.organizationDeletion()
}

// operation is the administrator's managed deletion, or the organization
// deletion service actor's admission record operation.
func (p *managedDeletePhase) operation() identity.FeatureOperation {
	if p.organizationDeletion() {
		return organizationDeletionStepOperation("admit")
	}
	return managedConnectionDeleteOperation()
}

// auditEvent is the admission's audit event: the administrator's protected
// action, or the service actor's record operation.
func (p *managedDeletePhase) auditEvent() string {
	if p.organizationDeletion() {
		return p.operation().OperationID
	}
	return managedDeleteAudit
}

func managedConnectionDeleteOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "scim", OperationID: managedDeleteAction, SchemaID: managedDeleteAction + ".managed-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func (p *managedDeletePhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: p.operation()}
}

func (p *managedDeletePhase) lifecycle() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: managedDeleteEvent, BeforeVersion: p.input.ExpectedVersion, AfterVersion: p.input.ExpectedVersion + 1}
}

func (p *managedDeletePhase) requestScope() kernel.RequestKeyScope {
	_, actor, kind := p.actor.subject()
	return kernel.RequestKeyScope{TenantID: p.actor.tenant(), ActorID: actor, ActorKind: kind, Method: "POST", RouteID: p.operation().OperationID}
}

func (p *managedDeletePhase) currentScope() scim.ConnectionScope {
	return scim.ConnectionScope{TenantID: p.actor.tenant(), OrganizationID: p.organization, ProviderConnectionID: p.selector.ConnectionID}
}

func (p *managedDeletePhase) caller(resourceType, target string) authorization.DecisionContext {
	_, actor, kind := p.actor.subject()
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(p.service.config.PolicyVersion), Request: authorization.Request{
		Subject: authorization.Subject{Kind: kind, ID: authorization.SubjectID(actor)}, Tenant: authorization.TenantID(p.actor.tenant()), Action: authorization.Action(p.operation().OperationID),
		Resource: authorization.Resource{Type: authorization.ResourceType(resourceType), ID: authorization.ResourceID(target)}, Environment: authorization.Environment{Time: time.Now().UTC()},
	}}
}

func (p *managedDeletePhase) compose() (*kernel.Coordinator, error) {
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
	config := p.writer.coordinator
	// Do not permit reservation takeover to renew the original authority window.
	config.LeaseDuration = time.Minute
	return kernel.NewCoordinatorWithCanonicalPostRequestKeys(p.service.pool, p.registry, config, p.keys)
}

const managedDeletePredecessorSQL = `SELECT c.provider_id,c.state,c.command_id,c.effect_digest
 FROM scim.managed_connections m JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE m.tenant_id=$1 AND m.organization_id=$2 AND m.connection_id=$3 AND c.version=$4::numeric
 AND c.state IN ('active','revoked')`

// organizationDeletionPredecessorSQL reads the service actor's exact SCIM
// connection of the deleted organization, managed or bootstrap, by its full
// primary key.
const organizationDeletionPredecessorSQL = `SELECT c.provider_id,c.state,c.command_id,c.effect_digest
 FROM scim.connections c
 WHERE c.tenant_id=$1 AND c.organization_id=$2 AND c.connection_id=$3 AND c.version=$4::numeric
 AND c.provider_id=$5 AND c.state IN ('active','revoked')`

func (p *managedDeletePhase) predecessor(x managedDeleteInput) (string, []any) {
	args := []any{string(x.Scope.TenantID), string(x.Scope.OrganizationID), string(x.Scope.ProviderConnectionID), strconv.FormatUint(x.ExpectedVersion, 10)}
	if p.organizationDeletion() {
		return organizationDeletionPredecessorSQL, append(args, string(p.provider))
	}
	return managedDeletePredecessorSQL, args
}

func (p *managedDeletePhase) PrepareRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, _ identity.RequestIntent) (wire []byte, err error) {
	defer func() { p.preparationErr = err }()
	aad, err := p.inputContext(b)
	if err != nil {
		return nil, err
	}
	x := managedDeleteInput{CommandID: b.Admission.CommandID, ExpectedVersion: p.selector.ExpectedVersion, Scope: p.currentScope()}
	var effect []byte
	sql, args := p.predecessor(x)
	err = p.service.pool.Raw().QueryRow(ctx, sql, args...).Scan(&x.Scope.ProviderID, &x.PreviousState, &x.PreviousCommand, &effect)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, identity.ConflictError{}
	}
	if err != nil {
		return nil, managedConnectionReadError(ctx, err)
	}
	if len(effect) != len(x.PreviousEffect) {
		return nil, identity.UnavailableError{}
	}
	x.PreviousEffect = [32]byte(effect)
	x.CascadeID, err = identity.NewCascadeID()
	if err != nil {
		return nil, err
	}
	x.Authority, err = p.captureAuthority(ctx)
	if err != nil {
		return nil, err
	}
	x.At = time.Now().UTC().Truncate(time.Microsecond)
	if err := p.actor.fresh(x.At); err != nil {
		return nil, err
	}
	plain, err := json.Marshal(x)
	if err != nil || len(plain) > managedDeleteMaximumInput {
		return nil, identity.UnavailableError{}
	}
	defer clear(plain)
	sealed, err := p.writer.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: p.writer.config.Provisioning.ActiveEnvelopeKeyID, Context: aad})
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	wire, err = sealed.MarshalBinary()
	if err != nil || len(wire) > managedDeleteMaximumInput+4096 {
		return nil, identity.UnavailableError{}
	}
	return wire, nil
}

func (p *managedDeletePhase) inputContext(b kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	if b.Namespace != p.keys.Namespace || b.Feature != p.registration() || b.Scope != p.requestScope() || b.PolicyVersion != p.service.config.PolicyVersion || b.IntentDigest == ([32]byte{}) || b.Admission.FingerprintKeyVersion == 0 {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(string(b.Admission.CommandID)); err != nil {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	frame, err := json.Marshal(struct {
		Namespace, Tenant, Actor, Command, Configuration string
		Policy                                           uint64
		KeyVersion                                       uint32
		Intent                                           [32]byte
	}{b.Namespace, string(b.Scope.TenantID), string(b.Scope.ActorID), string(b.Admission.CommandID), p.writer.config.Provisioning.ConfigurationID, b.PolicyVersion, b.Admission.FingerprintKeyVersion, b.IntentDigest})
	if err != nil {
		return envelope.Context{}, identity.UnavailableError{}
	}
	hash := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": "scim-managed-connection-delete-v1", "binding": base64.RawURLEncoding.EncodeToString(hash[:])})
}

func (p *managedDeletePhase) openInput(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (managedDeleteInput, [32]byte, error) {
	bad := func() (managedDeleteInput, [32]byte, error) {
		return managedDeleteInput{}, [32]byte{}, identity.UnavailableError{}
	}
	aad, err := p.inputContext(b)
	if err != nil || len(wire) == 0 || len(wire) > managedDeleteMaximumInput+4096 {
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
	var x managedDeleteInput
	if len(plain) > managedDeleteMaximumInput || json.Unmarshal(plain, &x) != nil {
		return bad()
	}
	canonical, err := json.Marshal(x)
	defer clear(canonical)
	if err != nil || !bytes.Equal(plain, canonical) || x.CommandID != b.Admission.CommandID ||
		x.Scope.TenantID != p.actor.tenant() || x.Scope.OrganizationID != p.organization || x.Scope.ProviderConnectionID != p.selector.ConnectionID ||
		!configuredID(string(x.Scope.ProviderID)) || (p.organizationDeletion() && x.Scope.ProviderID != p.provider) || x.ExpectedVersion != p.selector.ExpectedVersion || (x.PreviousState != "active" && x.PreviousState != "revoked") ||
		x.PreviousEffect == ([32]byte{}) || x.At.IsZero() || !x.Authority.ValidUntil.After(x.At) {
		return bad()
	}
	if _, err := identity.ParseCommandID(string(x.PreviousCommand)); err != nil {
		return bad()
	}
	if _, err := identity.ParseCascadeID(string(x.CascadeID)); err != nil {
		return bad()
	}
	return x, sha256.Sum256(plain), nil
}

func (p *managedDeletePhase) RestoreRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	x, _, err := p.openInput(ctx, b, wire)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	return p.binding(x), nil
}

func (p *managedDeletePhase) binding(x managedDeleteInput) identity.CommandBinding {
	op := p.operation()
	user, actor, kind := p.actor.subject()
	return identity.CommandBinding{CommandID: x.CommandID, TenantID: x.Scope.TenantID, UserID: user, ActorID: actor, ActorKind: kind,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: p.writer.config.Provisioning.PolicyID, PolicyVersion: p.service.config.PolicyVersion,
		CorrelationID: string(x.CommandID), RecordID: string(x.Scope.ProviderConnectionID)}
}

func (p *managedDeletePhase) restoreOriginal(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) error {
	x, effect, err := p.openInput(ctx, b, wire)
	if err != nil {
		return err
	}
	if p.organizationDeletion() {
		// Recovery may run without Apply: the retained authority must be this
		// service actor's for this organization deletion.
		if err := p.actor.retained(x.Authority); err != nil {
			return err
		}
	} else if p.cookie != nil {
		// Recovery may run without Apply. It must still use the original stored
		// session, not a replacement session for the same administrator.
		fingerprint, err := managedCreateSessionFingerprint(p.admin.session.Session)
		if err != nil || fingerprint != x.Authority.SessionFingerprint {
			return identity.ForbiddenError{}
		}
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding(x), Operation: p.operation(), Fields: []identity.FeatureField{
		{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: x.ExpectedVersion}},
		{Name: "scim.managed-delete-original", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: effect[:]}},
	}})
	if err != nil {
		return err
	}
	p.input, p.effect, p.command = x, effect, command
	return nil
}

func (p *managedDeletePhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if command == (identity.Command{}) || command != p.command || plan.Feature == nil || *plan.Feature != p.registration() || plan.SubjectType != managedCreateSubject ||
		plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle() || len(plan.Audits) != 1 || plan.Audits[0].EventType != p.auditEvent() || !plan.Audits[0].Required {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *managedDeletePhase) plan(coordinator *kernel.Coordinator) (kernel.CommandPlan, error) {
	binding, op, lifecycle := p.binding(p.input), p.operation(), p.lifecycle()
	actorKind := audit.ActorHuman
	if p.organizationDeletion() {
		actorKind = audit.ActorService
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, identity.UnavailableError{}
	}
	record, err := builder.Build(audit.RecordInput{OccurredAt: p.input.At, Action: p.auditEvent(), Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: actorKind, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: managedCreateSubject, ID: binding.RecordID}, Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID},
		Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: strconv.FormatUint(binding.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(binding.CommandID), "aggregate.type": managedCreateSubject, "aggregate.id": binding.RecordID, "aggregate.before_version": strconv.FormatUint(lifecycle.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(lifecycle.AfterVersion, 10), "retention.class": "protected"},
	})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, op, managedCreateSubject, record)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	registration := p.registration()
	return coordinator.PrepareCommandPlan(binding, p.command, kernel.CommandPlan{Contributors: p.registry.Descriptors(), Feature: &registration, SubjectType: managedCreateSubject, Lifecycle: &lifecycle,
		Audits: []kernel.AuditPlan{{EventType: p.auditEvent(), SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}})
}
