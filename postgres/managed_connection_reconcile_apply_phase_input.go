package scimpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

const managedReconcileApplyMaximumInput = 16384

type managedReconcileApplyInput struct {
	Child         managedReconcileWithdrawalInput
	CommandID     identity.CommandID
	Scope         scim.ConnectionScope
	Selector      scim.ConnectionReconcileRequest
	Configuration string
	Limits        scim.Limits
	Previous      managedRotateBinding
	Mappings      []byte
	At            time.Time
	Authority     managedCreateAuthority
	Group         *managedReconcileGroupApplyInput  `json:",omitempty"`
	GroupRepair   *managedReconcileGroupRepairInput `json:",omitempty"`
}

func (*managedReconcileApplyPhase) Descriptor() kernel.ContributorDescriptor {
	return managedReconcileApplyRegistration().Contributor
}
func (p *managedReconcileApplyPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.registration().Operation}
}
func (p *managedReconcileApplyPhase) registration() kernel.FeatureRegistration {
	if p.groupRepair != nil {
		return kernel.SCIMManagedReconcileGroupAddRegistration()
	}
	return managedReconcileApplyRegistration()
}

func (p *managedReconcileApplyPhase) inputContext(b kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	if b.Namespace != p.keys.Namespace || b.Scope != p.requestScope() || b.Feature != p.registration() ||
		b.PolicyVersion != p.service.config.PolicyVersion || b.IntentDigest == ([32]byte{}) || b.Admission.FingerprintKeyVersion == 0 {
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
	}{b.Namespace, b.Scope.Method, b.Scope.RouteID, string(b.Scope.TenantID), string(b.Scope.ActorID), string(b.Admission.CommandID), p.configuration(), b.PolicyVersion, b.Admission.FingerprintKeyVersion, b.IntentDigest})
	if err != nil {
		return envelope.Context{}, identity.UnavailableError{}
	}
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": "scim-managed-reconcile-apply-input-v1", "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

func (p *managedReconcileApplyPhase) PrepareRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, _ identity.RequestIntent) (wire []byte, err error) {
	defer func() { p.preparationErr = err }()
	aad, err := p.inputContext(b)
	if err != nil {
		return nil, err
	}
	x := managedReconcileApplyInput{CommandID: b.Admission.CommandID, Scope: scim.ConnectionScope{TenantID: p.admin.tenant, OrganizationID: p.view.Organization.ID, ProviderConnectionID: p.request.selector.ConnectionID}, Selector: p.request.selector, Configuration: p.configuration(), Limits: p.service.config.Limits}
	var digest, profile, effect []byte
	var policy, epoch, orgCredential string
	err = p.service.pool.Raw().QueryRow(ctx, managedRotatePreparationSQL, string(x.Scope.TenantID), string(x.Scope.OrganizationID), string(x.Scope.ProviderConnectionID), strconv.FormatUint(x.Selector.ExpectedVersion, 10)).Scan(&x.Scope.ProviderID, &x.Mappings, &policy, &x.Previous.Credential, &digest, &profile, &x.Previous.Expiry, &epoch, &orgCredential, &x.Previous.CommandID, &effect)
	if err != nil {
		return nil, managedConnectionReadError(ctx, err)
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
	source, err := p.sourceForInput(x)
	if err != nil {
		return nil, err
	}
	x.Authority, err = captureManagedCreateAuthority(ctx, source, p.admin, p.view)
	if err != nil {
		return nil, err
	}
	x.At = time.Now().UTC().Truncate(time.Microsecond)
	if !x.At.Before(x.Previous.Expiry) || x.Previous.ProvisioningEpoch != x.Authority.ProvisioningEpoch || x.Previous.OrganizationCredentialVersion != x.Authority.Organization.CredentialVersion {
		return nil, identity.ForbiddenError{}
	}
	if p.groupRepair != nil {
		x.GroupRepair, err = p.selectOriginalGroupRepair(ctx, x, source)
	} else if p.groupWithdrawal == nil {
		x.Child, err = p.selectOriginalWithdrawal(ctx, x, source)
	} else {
		x.Group, err = p.selectOriginalGroupWithdrawal(ctx, x, source)
	}
	if err != nil {
		return nil, err
	}
	if err := p.recheckAdmin(ctx); err != nil {
		return nil, err
	}
	plain, err := json.Marshal(x)
	if err != nil || len(plain) > managedReconcileApplyMaximumInput {
		return nil, identity.UnavailableError{}
	}
	defer clear(plain)
	sealed, err := p.writer.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: p.writer.config.Provisioning.ActiveEnvelopeKeyID, Context: aad})
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	wire, err = sealed.MarshalBinary()
	if err != nil || len(wire) > managedReconcileApplyMaximumInput+4096 {
		return nil, identity.UnavailableError{}
	}
	p.prepared = x.CommandID
	return wire, nil
}

func (p *managedReconcileApplyPhase) sourceForInput(x managedReconcileApplyInput) (*Service, error) {
	mappings, err := decodeManagedMappings(x.Mappings, x.Limits)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	source, err := p.writer.provisionedVersionService(p.service.pool, x.Scope, x.Previous.Credential, x.Previous.Digest, x.Previous.Expiry, mappings, x.Selector.ExpectedVersion)
	if err != nil || source.profile != x.Previous.Profile {
		return nil, identity.UnavailableError{}
	}
	return source, nil
}

func (p *managedReconcileApplyPhase) openInput(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (managedReconcileApplyInput, error) {
	bad := func() (managedReconcileApplyInput, error) {
		return managedReconcileApplyInput{}, identity.UnavailableError{}
	}
	aad, err := p.inputContext(b)
	if err != nil || len(wire) == 0 || len(wire) > managedReconcileApplyMaximumInput+4096 {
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
	var x managedReconcileApplyInput
	if len(plain) > managedReconcileApplyMaximumInput || json.Unmarshal(plain, &x) != nil {
		return bad()
	}
	canonical, err := json.Marshal(x)
	defer clear(canonical)
	if err != nil || !bytes.Equal(plain, canonical) || x.CommandID != b.Admission.CommandID || x.Scope.TenantID != p.admin.tenant || x.Scope.OrganizationID != p.view.Organization.ID || x.Scope.ProviderConnectionID != p.request.selector.ConnectionID || x.Selector != p.request.selector || x.Configuration != p.configuration() || x.Limits != p.service.config.Limits || x.At.IsZero() || !x.Authority.ValidUntil.After(x.At) || x.Previous.ProvisioningEpoch == 0 || x.Previous.OrganizationCredentialVersion == 0 || x.Previous.Digest == ([32]byte{}) || x.Previous.Profile == ([32]byte{}) || x.Previous.Effect == ([32]byte{}) || !managedBearerInputsValid(x.Scope, x.Previous.Credential, p.writer.config.CredentialKey) {
		return bad()
	}
	if _, err := identity.ParseCommandID(string(x.Previous.CommandID)); err != nil {
		return bad()
	}
	if err := p.validateOriginalChild(x); err != nil {
		return bad()
	}
	return x, nil
}

func (p *managedReconcileApplyPhase) binding(x managedReconcileApplyInput) identity.CommandBinding {
	op := p.registration().Operation
	return identity.CommandBinding{CommandID: x.CommandID, TenantID: x.Scope.TenantID, UserID: p.admin.user, ActorID: identity.ActorID(p.admin.user), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: p.writer.config.Provisioning.PolicyID, PolicyVersion: p.service.config.PolicyVersion, CorrelationID: string(x.CommandID), RecordID: string(x.Scope.ProviderConnectionID)}
}

func (p *managedReconcileApplyPhase) RestoreRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	x, err := p.openInput(ctx, b, wire)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	return p.binding(x), nil
}

func (p *managedReconcileApplyPhase) acceptInput(x managedReconcileApplyInput) error {
	fingerprint, err := managedCreateSessionFingerprint(p.admin.session.Session)
	if err != nil || fingerprint != x.Authority.SessionFingerprint {
		return identity.ForbiddenError{}
	}
	source, err := p.sourceForInput(x)
	if err != nil {
		return err
	}
	command, err := managedReconcileApplyOriginalCommand(p.binding(x), x)
	if err != nil {
		return err
	}
	p.input, p.source, p.command = x, source, command
	return nil
}
