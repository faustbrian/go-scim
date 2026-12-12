package scimpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

const bulkProgressInputProfile = "scim-connection-deletion-bulk-worker-v1"

type bulkProgressWorkerInput struct {
	CommandID identity.CommandID
	Scope     ConnectionDeletionBulkProgressScope
	At        time.Time
	Authority managedDeleteAuthority
	// Keep unchanged serialized custody for existing progress attempts.
	Child                  *ConnectionDeletionUnstartedBulkChildScope `json:",omitempty"`
	AbortedChild           bool                                       `json:",omitempty"`
	RecoverGroup           bool                                       `json:",omitempty"`
	AuditOriginal          identity.CommandID                         `json:",omitempty"`
	AuditKeyVersion        uint32                                     `json:",omitempty"`
	SSOOriginal            identity.CommandID                         `json:",omitempty"`
	SSOProof               []byte                                     `json:",omitempty"`
	OrganizationOriginal   identity.CommandID                         `json:",omitempty"`
	OrganizationKeyVersion uint32                                     `json:",omitempty"`
	SCIMOriginal           identity.CommandID                         `json:",omitempty"`
	SCIMKeyVersion         uint32                                     `json:",omitempty"`
	SettlementOriginal     identity.CommandID                         `json:",omitempty"`
}

func (p *managedBulkProgressWorker) inputContext(b kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	if b.Namespace != p.actor.writer.keys.Namespace || b.Feature != p.registration() || b.Scope != p.requestScope() ||
		b.PolicyVersion != p.actor.service.config.PolicyVersion || b.IntentDigest == ([32]byte{}) ||
		b.Admission.FingerprintKeyVersion == 0 {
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
	}{b.Namespace, b.Scope.Method, b.Scope.RouteID, string(b.Scope.TenantID), string(b.Scope.ActorID), string(b.Admission.CommandID),
		p.actor.writer.config.Provisioning.ConfigurationID, b.PolicyVersion, b.Admission.FingerprintKeyVersion, b.IntentDigest})
	if err != nil {
		return envelope.Context{}, identity.UnavailableError{}
	}
	hash := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": bulkProgressInputProfile, "binding": base64.RawURLEncoding.EncodeToString(hash[:])})
}

func (p *managedBulkProgressWorker) PrepareRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, _ identity.RequestIntent) (wire []byte, err error) {
	defer func() { p.preparationErr = err }()
	aad, err := p.inputContext(b)
	if err != nil {
		return nil, err
	}
	x := bulkProgressWorkerInput{CommandID: b.Admission.CommandID, Scope: p.scope, Child: p.child, AbortedChild: p.abortedChild, RecoverGroup: p.recoverGroup}
	if p.auditAck != nil {
		x.AuditOriginal = p.auditAck.original.OriginalCommandID
		x.AuditKeyVersion = p.actor.service.deletionAudit.current
	}
	if p.ssoAck != nil {
		x.SSOOriginal, x.SSOProof = p.ssoAck.original, p.ssoAck.wire
	}
	if p.organizationAck != nil {
		x.OrganizationOriginal = p.organizationAck.original
		x.OrganizationKeyVersion = p.actor.service.deletionOrganization.current
	}
	if p.scimAck != nil {
		x.SCIMOriginal = p.scimAck.original
		x.SCIMKeyVersion = p.actor.service.deletionSCIM.current
	}
	if p.settlement != nil {
		x.SettlementOriginal = p.settlement.original
	}
	x.Authority, err = p.actor.captureAuthority(ctx, p.binding(x.CommandID))
	if err != nil {
		return nil, err
	}
	x.At = time.Now().UTC().Truncate(time.Microsecond)
	if !x.At.Before(x.Authority.ValidUntil) {
		return nil, identity.ForbiddenError{}
	}
	plain, err := json.Marshal(x)
	defer clear(plain)
	if err != nil || len(plain) > managedDeleteMaximumInput {
		return nil, identity.UnavailableError{}
	}
	writer := p.actor.writer
	sealed, err := writer.crypto.Encrypt(ctx, envelope.EncryptRequest{
		Plaintext: plain, KeyReference: writer.config.Provisioning.ActiveEnvelopeKeyID, Context: aad,
	})
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	wire, err = sealed.MarshalBinary()
	if err != nil || len(wire) > managedDeleteMaximumInput+4096 {
		return nil, identity.UnavailableError{}
	}
	return wire, nil
}

func (p *managedBulkProgressWorker) openInput(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) error {
	aad, err := p.inputContext(b)
	if err != nil || len(wire) == 0 || len(wire) > managedDeleteMaximumInput+4096 {
		return identity.UnavailableError{}
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return identity.UnavailableError{}
	}
	plain, err := p.actor.writer.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		return identity.UnavailableError{}
	}
	defer clear(plain)
	var x bulkProgressWorkerInput
	if len(plain) > managedDeleteMaximumInput || json.Unmarshal(plain, &x) != nil {
		return identity.UnavailableError{}
	}
	canonical, err := json.Marshal(x)
	defer clear(canonical)
	if err != nil || !bytes.Equal(plain, canonical) || x.CommandID != b.Admission.CommandID || x.Scope != p.scope ||
		(x.Child == nil) != (p.child == nil) || x.Child != nil && *x.Child != *p.child || x.AbortedChild != p.abortedChild ||
		x.RecoverGroup != p.recoverGroup || x.At.IsZero() || !x.At.Before(x.Authority.ValidUntil) {
		return identity.UnavailableError{}
	}
	if p.auditAck == nil {
		if x.AuditOriginal != "" || x.AuditKeyVersion != 0 {
			return identity.UnavailableError{}
		}
	} else if x.AuditOriginal != p.auditAck.original.OriginalCommandID || x.AuditKeyVersion == 0 ||
		p.actor.service.deletionAudit.keys[x.AuditKeyVersion] == (identity.LifecycleAcknowledgementEvidenceKey{}) {
		return identity.UnavailableError{}
	}
	if p.ssoAck == nil {
		if x.SSOOriginal != "" || len(x.SSOProof) != 0 {
			return identity.UnavailableError{}
		}
	} else if x.SSOOriginal != p.ssoAck.original || !bytes.Equal(x.SSOProof, p.ssoAck.wire) {
		return identity.UnavailableError{}
	}
	if p.organizationAck == nil {
		if x.OrganizationOriginal != "" || x.OrganizationKeyVersion != 0 {
			return identity.UnavailableError{}
		}
	} else if x.OrganizationOriginal != p.organizationAck.original || x.OrganizationKeyVersion == 0 ||
		p.actor.service.deletionOrganization.keys[x.OrganizationKeyVersion] == (identity.LifecycleAcknowledgementEvidenceKey{}) {
		return identity.UnavailableError{}
	}
	if p.scimAck == nil {
		if x.SCIMOriginal != "" || x.SCIMKeyVersion != 0 {
			return identity.UnavailableError{}
		}
	} else if x.SCIMOriginal != p.scimAck.original || x.SCIMKeyVersion == 0 ||
		p.actor.service.deletionSCIM.keys[x.SCIMKeyVersion] == (identity.LifecycleAcknowledgementEvidenceKey{}) {
		return identity.UnavailableError{}
	}
	if p.settlement == nil {
		if x.SettlementOriginal != "" {
			return identity.UnavailableError{}
		}
	} else if x.SettlementOriginal != p.settlement.original {
		return identity.UnavailableError{}
	}
	fingerprint, err := managedCreateSessionFingerprint(p.actor.admin.session.Session)
	if err != nil || fingerprint != x.Authority.SessionFingerprint {
		return identity.ForbiddenError{}
	}
	p.input = x
	return nil
}
