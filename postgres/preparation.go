package scimpostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// Only this code-free original metadata is encrypted in the existing immutable
// request-key mapping. It is not a second journal, receipt or current authority.
type originalInput struct {
	Schema    uint8
	Command   identity.CommandID
	ID        string
	Version   scim.Version
	At        time.Time
	Profile   [32]byte
	Admission admissionSnapshot
	// Schema 2 retains the pre-mutation projection, not another outcome or
	// permission. The existing journal alone decides whether effects committed.
	// Old schema-1 creation/bootstrap custody remains byte-compatible.
	Operation          scim.Operation          `json:",omitempty"`
	Current            *scim.Resource          `json:",omitempty"`
	KernelVersion      uint64                  `json:",omitempty"`
	UserAuthority      uint64                  `json:",omitempty"`
	Generation         int64                   `json:",omitempty"`
	ManagedWithdrawal  *managedWithdrawalInput `json:",omitempty"`
	ManagedPatchUser   identity.UserID         `json:",omitempty"`
	ManagedReplaceUser identity.UserID         `json:",omitempty"`
}

func (i originalInput) deactivationUser() identity.UserID {
	if i.ManagedReplaceUser != "" {
		return i.ManagedReplaceUser
	}
	return i.ManagedPatchUser
}

// Preserve the existing 4 KiB scalar provenance allowance while adding at most
// one native 128 KiB projection. The local keyring envelope's bounded key
// reference, wrapped key, nonce and framing fit a separate 4 KiB allowance.
const originalPlaintextBytes = 131072 + 4096
const originalCiphertextBytes = originalPlaintextBytes + 4096

func (s *Service) requestIntent(canonical []byte, operation string) (identity.RequestIntent, error) {
	c := s.config()
	h := hmac.New(sha256.New, c.IntentKey[:])
	_, _ = h.Write([]byte("scim-postgres/request-intent/v1\x00"))
	_, _ = h.Write(canonical)
	return identity.NewRequestIntent([]identity.FeatureField{{Name: "configuration", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: s.profile[:]}}, {Name: "canonical", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: h.Sum(nil)}}, {Name: "operation", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: operation}}})
}

func (p *nativePhase) PrepareRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, _ identity.RequestIntent) ([]byte, error) {
	if p.bulk != nil {
		return p.prepareBulkRequest(ctx, b)
	}
	aad, err := p.preparationAAD(b)
	if err != nil {
		return nil, err
	}
	input, err := p.newOriginalInput(ctx, b.Admission.CommandID)
	if err != nil {
		return nil, err
	}
	wire, err := json.Marshal(input)
	if err != nil || len(wire) > originalPlaintextBytes {
		return nil, ErrInvalidConfiguration
	}
	defer clear(wire)
	sealed, err := p.service.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: wire, KeyReference: p.service.config().ActiveEnvelopeKeyID, Context: aad})
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	encoded, err := sealed.MarshalBinary()
	if err != nil || len(encoded) > originalCiphertextBytes {
		return nil, identity.UnavailableError{}
	}
	return encoded, nil
}

func (p *nativePhase) newOriginalInput(ctx context.Context, command identity.CommandID) (originalInput, error) {
	if _, err := identity.ParseCommandID(string(command)); err != nil {
		return originalInput{}, identity.ForbiddenError{}
	}
	input := originalInput{Schema: 1, Command: command, At: time.Now().UTC().Truncate(time.Microsecond), Profile: p.service.profile}
	var err error
	input.Admission, err = p.service.captureAdmission(ctx, p.admission)
	if err != nil {
		return originalInput{}, err
	}
	if _, err := p.service.restoreAdmission(input.Admission, input.At); err != nil {
		return originalInput{}, err
	}
	if p.bootstrap {
		return input, nil
	}
	if p.group() {
		input.Schema, input.Operation = 3, p.intent.Operation
	}
	if p.intent.Operation != "" && !nativeCreate(p.intent.Operation) {
		if !nativeMutation(p.intent.Operation) {
			return originalInput{}, identity.ForbiddenError{}
		}
		if p.intent.ResourceID == "" || len(p.intent.ResourceID) > 128 || !utf8.ValidString(p.intent.ResourceID) {
			return originalInput{}, identity.InvalidInputError{Field: "scim_resource_id"}
		}
		input.Operation, input.ID = p.intent.Operation, p.intent.ResourceID
		if !p.group() {
			input.Schema = 2
		}
		bridge := &protocolBridge{service: p.service, groups: p.group()}
		read := bridge.Get
		if p.group() {
			read = bridge.GetGroup
		}
		current, err := read(ctx, p.intent.Scope, p.intent.ResourceID)
		if err != nil && !errors.Is(err, scim.ErrNotFound) {
			return originalInput{}, err
		}
		if err == nil {
			wire, err := json.Marshal(current)
			if err != nil || len(wire) > 131072 {
				return originalInput{}, identity.UnavailableError{}
			}
			args := append(scopeArgs(p.intent.Scope), input.ID, wire)
			query := `SELECT generation FROM scim.users WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5 AND resource=$6 AND deleted_at IS NULL`
			if p.group() {
				query = `SELECT generation FROM scim.groups WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5 AND resource=$6 AND deleted_at IS NULL`
			}
			user := identity.UserID(input.ID)
			if p.managedWithdrawalProfile() {
				err = p.service.pool.Raw().QueryRow(ctx, managedWithdrawalPrepareSQL, args...).Scan(&input.Generation, &user)
			} else {
				err = p.service.pool.Raw().QueryRow(ctx, query, args...).Scan(&input.Generation)
			}
			clear(wire)
			if err != nil || input.Generation < 1 {
				return originalInput{}, identity.UnavailableError{}
			}
			input.Current = &current
			if input.At.Before(current.LastModified) {
				input.At = current.LastModified
			}
			if !p.group() {
				status, err := p.service.directory.GetStatus(ctx, identity.UserStatusQuery{TenantID: p.intent.Scope.TenantID, UserID: user})
				if err != nil || status.User.Status != identity.StatusActive {
					return originalInput{}, identity.ForbiddenError{}
				}
				input.KernelVersion, input.UserAuthority = status.User.Version, status.AuthorityVersion
			}
			if p.inactive {
				if p.managedUserReplace() {
					input.ManagedReplaceUser = user
				} else {
					input.ManagedPatchUser = user
				}
			}
			if p.managedDelete() || p.inactive && current.Version == p.intent.IfMatch && (p.managedUserReplace() || !inactiveProjection(&current)) {
				if err := p.prepareManagedWithdrawal(ctx, &input, user); err != nil {
					return originalInput{}, err
				}
			}
		}
		version, err := identity.NewCommandID()
		if err != nil {
			return originalInput{}, err
		}
		input.Version = scim.Version(`"` + string(version) + `"`)
		return input, nil
	}
	id, err := identity.NewSubjectID()
	if err != nil {
		return originalInput{}, err
	}
	version, err := identity.NewCommandID()
	if err != nil {
		return originalInput{}, err
	}
	input.ID, input.Version = string(id), scim.Version(`"`+string(version)+`"`)
	return input, nil
}

func (p *nativePhase) restoreOriginal(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (originalInput, error) {
	if len(wire) == 0 || len(wire) > originalCiphertextBytes {
		return originalInput{}, identity.UnavailableError{}
	}
	aad, err := p.preparationAAD(b)
	if err != nil {
		return originalInput{}, err
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return originalInput{}, identity.UnavailableError{}
	}
	plain, err := p.service.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		return originalInput{}, identity.UnavailableError{}
	}
	defer clear(plain)
	var input originalInput
	if len(plain) > originalPlaintextBytes || json.Unmarshal(plain, &input) != nil || input.Schema != 1 && input.Schema != 2 && input.Schema != 3 || input.Command != b.Admission.CommandID || input.Profile != p.service.profile || input.At.IsZero() || input.At.Year() < 1 || input.At.Year() > 9999 || !input.At.Equal(input.At.Truncate(time.Microsecond)) {
		return originalInput{}, identity.UnavailableError{}
	}
	if _, err := p.service.restoreAdmission(input.Admission, input.At); err != nil {
		return originalInput{}, identity.UnavailableError{}
	}
	if !p.validOriginalWithdrawal(input) {
		return originalInput{}, identity.UnavailableError{}
	}
	if p.bootstrap {
		if input.Schema != 1 || input.ID != "" || input.Version != "" || input.Operation != "" || input.Current != nil || input.KernelVersion != 0 || input.UserAuthority != 0 || input.Generation != 0 {
			return originalInput{}, identity.UnavailableError{}
		}
		return input, nil
	}
	if p.group() {
		if err := p.validateGroupOriginal(input); err != nil {
			return originalInput{}, err
		}
		return input, nil
	}
	if err := p.validateUserOriginal(input); err != nil {
		return originalInput{}, err
	}
	return input, nil
}

func (p *nativePhase) validOriginalWithdrawal(input originalInput) bool {
	if input.ManagedPatchUser != "" && !p.managedUserPatch() || input.ManagedReplaceUser != "" && !p.managedUserReplace() {
		return false
	}
	user := input.deactivationUser()
	if p.bulkChild != nil && (p.bulkChild.managedReplace || p.bulkChild.managedPatch) && input.Current != nil && p.inactive != (user != "") {
		return false
	}
	if user == "" {
		// Legacy deactivation preparations carry neither subject field. Their
		// committed receipts remain readable; Apply cannot newly deactivate.
		return (input.ManagedWithdrawal != nil) == (p.managedDelete() && input.Current != nil) &&
			(input.ManagedWithdrawal == nil || validManagedWithdrawal(input.ManagedWithdrawal))
	}
	if _, err := identity.ParseSubjectID(string(user)); err != nil || !p.inactive || input.Current == nil {
		return false
	}
	want := input.Current.Version == p.intent.IfMatch && (p.managedUserReplace() || !inactiveProjection(input.Current))
	return (input.ManagedWithdrawal != nil) == want && (!want ||
		validManagedWithdrawal(input.ManagedWithdrawal) && input.ManagedWithdrawal.UserID == user)
}

func (p *nativePhase) validateUserOriginal(input originalInput) error {
	if input.Schema == 1 {
		if p.intent.Operation != "" && p.intent.Operation != scim.UserCreate || input.Operation != "" || input.Current != nil || input.KernelVersion != 0 || input.UserAuthority != 0 || input.Generation != 0 {
			return identity.UnavailableError{}
		}
	} else {
		if input.Schema != 2 || !nativeMutation(input.Operation) || p.group() || input.Operation != p.intent.Operation || input.ID != p.intent.ResourceID || input.Current == nil && (input.KernelVersion != 0 || input.UserAuthority != 0 || input.Generation != 0) {
			return identity.UnavailableError{}
		}
		if current := input.Current; current != nil {
			wire, err := json.Marshal(current)
			if err != nil || len(wire) > 131072 || current.ID != input.ID || !nativeVersion(current.Version) || current.CreatedAt.IsZero() || current.LastModified.Before(current.CreatedAt) || current.LastModified.After(input.At) || input.Generation < 1 {
				return identity.UnavailableError{}
			}
			if input.KernelVersion == 0 || input.UserAuthority == 0 || p.managedDelete() && !validManagedWithdrawal(input.ManagedWithdrawal) {
				return identity.UnavailableError{}
			}
		}
	}
	if input.Schema == 1 || input.Current != nil {
		if _, err := identity.ParseSubjectID(input.ID); err != nil {
			return identity.UnavailableError{}
		}
	} else if input.ID == "" || len(input.ID) > 128 || !utf8.ValidString(input.ID) {
		return identity.UnavailableError{}
	}
	if !nativeVersion(input.Version) {
		return identity.UnavailableError{}
	}
	return nil
}

func (p *nativePhase) preparationAAD(b kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	c := p.service.config()
	if b.Namespace != p.service.requestKeys(p).Namespace || b.Scope.TenantID != c.Scope.TenantID || b.Scope.ActorID != c.ActorID || b.Scope.ActorKind != authorization.SubjectServiceAccount || b.Scope.Method != p.method() || b.Scope.RouteID != p.operation().OperationID || b.Feature != p.registration() || b.PolicyVersion != c.PolicyVersion || b.IntentDigest == ([32]byte{}) || b.Admission.FingerprintKeyVersion == 0 {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(string(b.Admission.CommandID)); err != nil {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	return originalPreparationAAD(b, p.service.profile)
}

func originalPreparationAAD(b kernel.RequestKeyPreparationBinding, profile [32]byte) (envelope.Context, error) {
	frame, err := json.Marshal(struct {
		Namespace             string
		Scope                 kernel.RequestKeyScope
		Admission             kernel.RequestKeyAdmission
		Feature               kernel.FeatureRegistration
		Policy                uint64
		Intent, Configuration [32]byte
	}{b.Namespace, b.Scope, b.Admission, b.Feature, b.PolicyVersion, b.IntentDigest, profile})
	if err != nil {
		return envelope.Context{}, identity.UnavailableError{}
	}
	digest := sha256.Sum256(frame)
	clear(frame)
	return envelope.NewContext(map[string]string{"profile": "scim-native-original-input-v1", "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

func (s *Service) caller(operation, target, kind string) authorization.DecisionContext {
	c := s.config()
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(c.PolicyVersion), Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(c.ActorID)}, Tenant: authorization.TenantID(c.Scope.TenantID), Action: authorization.Action(operation), Resource: authorization.Resource{Type: authorization.ResourceType(kind), ID: authorization.ResourceID(target)}, Environment: authorization.Environment{Time: time.Now().UTC()}}}
}

func (p *nativePhase) resolveOriginal(ctx context.Context, key string, canonical []byte) error {
	c := p.service.config()
	intent, err := p.service.requestIntent(canonical, p.operation().OperationID)
	if err != nil {
		return err
	}
	coordinator, registry, err := p.service.coordinator(p)
	if err != nil {
		return err
	}
	p.coordinator, p.registry = coordinator, registry
	scope := kernel.RequestKeyScope{TenantID: c.Scope.TenantID, ActorID: c.ActorID, ActorKind: authorization.SubjectServiceAccount, Method: p.method(), RouteID: p.operation().OperationID}
	caller := p.service.caller(scope.RouteID, scope.RouteID, "identity.request-admission")
	var binding kernel.RequestKeyPreparationBinding
	var wire []byte
	if nativeDelete(p.intent.Operation) && !p.bootstrap {
		// Stable DELETE identity is connection/route/target/If-Match, not the
		// entire canonical request. Query changes remain full-intent conflicts
		// against that one original, never permission to allocate another one.
		// The kernel applies its stable private lookup-key HMAC; neither the
		// adapter intent key nor rotating fingerprint keys select the original.
		frame, frameErr := json.Marshal(struct {
			Scope      scim.Scope
			Operation  scim.Operation
			ResourceID string
			IfMatch    scim.Version
		}{c.Scope, p.intent.Operation, p.intent.ResourceID, p.intent.IfMatch})
		if frameErr != nil {
			return identity.UnavailableError{}
		}
		digest := sha256.Sum256(frame)
		clear(frame)
		selectorBytes := append([]byte("scim-native-delete-selector-v1\x00"), digest[:]...)
		selector, selectorErr := kernel.NewCanonicalRequestKey(selectorBytes)
		if selectorErr != nil {
			return selectorErr
		}
		var optional *identity.IdempotencyKey
		if key != "" {
			idempotency, keyErr := identity.NewIdempotencyKey([]byte(key))
			if keyErr != nil {
				return scim.NewError(400, "invalidValue")
			}
			optional = &idempotency
		}
		if optional != nil {
			// Detect an existing alias bound to another selector before any
			// target lookup/preparation. Resolve still owns atomic late-alias
			// attachment before the original command can execute.
			_, prior, _, readErr := coordinator.ReadPreparedCanonicalRequest(ctx, scope, selector, optional, intent, caller, p.registration(), p)
			clear(prior)
			if readErr != nil {
				return readErr
			}
		}
		binding, wire, err = coordinator.ResolvePreparedCanonicalRequest(ctx, scope, selector, optional, intent, caller, p.registration(), p)
	} else {
		idempotency, keyErr := identity.NewIdempotencyKey([]byte(key))
		if keyErr != nil {
			return scim.NewError(400, "invalidValue")
		}
		if p.service.standalonePatchPreparationProvenance && p.bulk == nil && p.bulkChild == nil && p.managedUserPatch() {
			provenance := kernel.SCIMStandalonePatchPreparationProvenance{
				Scope: kernel.SCIMStandalonePatchPreparationScope{
					OrganizationID: identity.SubjectID(c.Scope.OrganizationID),
					ProviderID:     c.Scope.ProviderID,
					ConnectionID:   identity.SubjectID(c.Scope.ConnectionID),
				},
				Profile: p.service.profile,
			}
			binding, wire, err = coordinator.ResolvePreparedSCIMStandalonePatch(ctx, scope, idempotency, intent, caller, p.registration(), p, provenance)
		} else {
			binding, wire, err = coordinator.ResolvePreparedRequestKey(ctx, scope, idempotency, intent, caller, p.registration(), p)
		}
	}
	if err != nil {
		return err
	}
	defer clear(wire)
	p.original, err = p.restoreOriginal(ctx, binding, wire)
	return err
}

func (p *nativePhase) managedUserPatch() bool {
	return p.service.managed != nil && !p.bootstrap && p.intent.Operation == scim.UserPatch &&
		(p.bulkChild == nil || p.bulkChild.managedPatch)
}

// The input is already bounded and canonicalized by the protocol owner. The
// digest selects this exact scoped request, including its precondition. Only
// the existing coordinator stores the keyed lookup and original intent; the
// internal key is never assigned to the caller's WriteIntent.
func managedUserPatchKey(intent scim.WriteIntent) (string, error) {
	if intent.IdempotencyKey != "" {
		return "", scim.NewError(400, "invalidValue")
	}
	scope, err := json.Marshal(intent.Scope)
	if err != nil {
		return "", identity.UnavailableError{}
	}
	h := sha256.New()
	_, _ = h.Write([]byte("scim-managed-user-patch-v1\x00"))
	_, _ = h.Write(scope)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(intent.CanonicalRequest)
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)), nil
}

func (p *nativePhase) managedUserReplace() bool {
	return p.service.managed != nil && !p.bootstrap && p.intent.Operation == scim.UserReplace &&
		(p.bulkChild == nil || p.bulkChild.managedReplace)
}

// Only the explicit admitted managed Group Replace entry point selects durable
// headerless replacement. Ordinary GroupsService and Bulk keep their key policy.
type managedGroupReplaceSelectionKey struct{}

func (p *nativePhase) managedGroupReplace(ctx context.Context) bool {
	return p.service.managed != nil && !p.bootstrap && p.bulkChild == nil && p.intent.Operation == scim.GroupReplace && ctx.Value(managedGroupReplaceSelectionKey{}) == p.service
}

// Group Patch's headerless selection is invocation-local too, so the ordinary
// Group and Bulk key policies do not change when this entry point is composed.
type managedGroupPatchSelectionKey struct{}

func (p *nativePhase) managedGroupPatch(ctx context.Context) bool {
	return p.service.managed != nil && !p.bootstrap && p.bulkChild == nil && p.intent.Operation == scim.GroupPatch && ctx.Value(managedGroupPatchSelectionKey{}) == p.service
}

// Keep each selected write's canonical domain separate. All retain the existing
// coordinator's immutable original request and journal, never a caller key.
func managedUserReplaceKey(intent scim.WriteIntent) (string, error) {
	return managedCanonicalWriteKey(intent, "scim-managed-user-replace-v1\x00")
}

func managedGroupReplaceKey(intent scim.WriteIntent) (string, error) {
	return managedCanonicalWriteKey(intent, "scim-managed-group-replace-v1\x00")
}

func managedGroupPatchKey(intent scim.WriteIntent) (string, error) {
	return managedCanonicalWriteKey(intent, "scim-managed-group-patch-v1\x00")
}

func managedCanonicalWriteKey(intent scim.WriteIntent, domain string) (string, error) {
	if intent.IdempotencyKey != "" {
		return "", scim.NewError(400, "invalidValue")
	}
	scope, err := json.Marshal(intent.Scope)
	if err != nil {
		return "", identity.UnavailableError{}
	}
	h := sha256.New()
	_, _ = h.Write([]byte(domain))
	_, _ = h.Write(scope)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(intent.CanonicalRequest)
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)), nil
}

func nativeMutation(op scim.Operation) bool {
	return op == scim.UserReplace || op == scim.UserPatch || op == scim.UserDelete || op == scim.GroupReplace || op == scim.GroupPatch || op == scim.GroupDelete
}

func nativeVersion(version scim.Version) bool {
	if len(version) != 24 || version[0] != '"' || version[23] != '"' {
		return false
	}
	_, err := identity.ParseCommandID(string(version[1:23]))
	return err == nil
}

func (p *nativePhase) method() string {
	if !p.bootstrap {
		switch p.intent.Operation {
		case scim.UserReplace, scim.GroupReplace:
			return "PUT"
		case scim.UserPatch, scim.GroupPatch:
			return "PATCH"
		case scim.UserDelete, scim.GroupDelete:
			return "DELETE"
		}
	}
	return "POST"
}
