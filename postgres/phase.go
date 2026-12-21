package scimpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
)

type nativePhase struct {
	service     *Service
	bulk        *bulkAdmissionPhase
	bulkChild   *bulkChildExecution
	dependency  *bulkDependencyProbe
	denialOnly  kernel.FeatureFailureCode
	bootstrap   bool
	admission   invocation
	original    originalInput
	coordinator *kernel.Coordinator
	registry    *kernel.ContributorRegistry
	command     identity.Command
	creation    identity.CreateUserCommand
	update      kernel.SCIMUserUpdateIntent
	resource    scim.Resource
	effect      [32]byte
	intent      scim.WriteIntent
	inactive    bool
	withdrawal  *managedWithdrawalEffect
}

func (p *nativePhase) Descriptor() kernel.ContributorDescriptor {
	if p.managedDelete() {
		return kernel.ContributorDescriptor{Owner: "scim/postgres", ContractID: "identity.scim.managed", Version: 1}
	}
	return kernel.ContributorDescriptor{Owner: "scim/postgres", ContractID: "identity.scim", Version: 1}
}
func (p *nativePhase) FeatureOperations() []identity.FeatureOperation {
	if p.managedDelete() {
		return []identity.FeatureOperation{managedDeleteOperation()}
	}
	if p.intent.Operation == bulkInvalidChild {
		return []identity.FeatureOperation{kernel.SCIMBulkInvalidChildOperation()}
	}
	if p.bulk != nil {
		return []identity.FeatureOperation{mutationOperation(scim.Bulk)}
	}
	return []identity.FeatureOperation{userOperation(), connectionOperation(), mutationOperation(scim.UserReplace), mutationOperation(scim.UserPatch), mutationOperation(scim.UserDelete), mutationOperation(scim.GroupCreate), mutationOperation(scim.GroupReplace), mutationOperation(scim.GroupPatch), mutationOperation(scim.GroupDelete)}
}
func userOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "scim", OperationID: string(scim.UserCreate), SchemaID: "identity.scim.user-create.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}
func connectionOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-create", SchemaID: "identity.scim.connection-create.configured-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}
func mutationOperation(op scim.Operation) identity.FeatureOperation {
	operation := identity.FeatureOperation{Owner: "scim", OperationID: string(op), SchemaID: string(op) + ".native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if nativePatch(op) {
		operation.VersionPolicy = identity.FeatureVersionSequentialOrUnchanged
	}
	return operation
}
func (p *nativePhase) operation() identity.FeatureOperation {
	if p.managedDelete() {
		return managedDeleteOperation()
	}
	if p.intent.Operation == bulkInvalidChild {
		return kernel.SCIMBulkInvalidChildOperation()
	}
	if p.bulk != nil {
		return mutationOperation(scim.Bulk)
	}
	if p.bootstrap {
		return connectionOperation()
	}
	if p.intent.Operation != "" && p.intent.Operation != scim.UserCreate {
		return mutationOperation(p.intent.Operation)
	}
	return userOperation()
}
func (p *nativePhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: p.operation()}
}
func (p *nativePhase) subjectType() string {
	if p.intent.Operation == bulkInvalidChild {
		return "scim_bulk_child"
	}
	if p.bulk != nil {
		return "scim_bulk"
	}
	if p.bootstrap {
		return "scim_connection"
	}
	if p.group() {
		return "scim_group"
	}
	return "scim_user"
}
func (p *nativePhase) eventType() string {
	if p.bulk != nil {
		return "identity.scim.bulk_admitted.v1"
	}
	if p.bootstrap {
		return "identity.scim.connection_created.v1"
	}
	switch p.intent.Operation {
	case scim.UserReplace:
		return "identity.scim.user_replaced.v1"
	case scim.UserPatch:
		if p.noOpPatch() {
			return "identity.scim.user_patch_noop.v1"
		}
		return "identity.scim.user_patched.v1"
	case scim.UserDelete:
		return "identity.scim.user_deleted.v1"
	case scim.GroupCreate:
		return "identity.scim.group_created.v1"
	case scim.GroupReplace:
		return "identity.scim.group_replaced.v1"
	case scim.GroupPatch:
		if p.noOpPatch() {
			return "identity.scim.group_patch_noop.v1"
		}
		return "identity.scim.group_patched.v1"
	case scim.GroupDelete:
		return "identity.scim.group_deleted.v1"
	}
	return "identity.scim.user_created.v1"
}

func (p *nativePhase) noOpPatch() bool {
	return nativePatch(p.intent.Operation) && p.original.Current != nil && p.resource.Version == p.original.Current.Version
}

func (p *nativePhase) lifecycle() kernel.LifecyclePlan {
	if !nativeMutation(p.intent.Operation) {
		return kernel.LifecyclePlan{EventType: p.eventType(), AfterVersion: 1}
	}
	if p.original.Generation < 1 || p.original.Generation == math.MaxInt64 && !p.noOpPatch() {
		return kernel.LifecyclePlan{}
	}
	before := uint64(p.original.Generation)
	after := before
	if !p.noOpPatch() {
		after++
	}
	return kernel.LifecyclePlan{EventType: p.eventType(), BeforeVersion: before, AfterVersion: after}
}

func (p *nativePhase) initialize(ctx context.Context, canonical []byte) error {
	c, op := p.service.config(), p.operation()
	id := string(p.originalUserID())
	if p.bootstrap || p.group() || p.intent.Operation == bulkInvalidChild {
		id = string(c.ActorID)
	}
	record := p.original.ID
	if p.bootstrap {
		record = c.Scope.ConnectionID
	}
	b := identity.CommandBinding{CommandID: p.original.Command, TenantID: c.Scope.TenantID, UserID: identity.UserID(id), ActorID: c.ActorID, ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, PolicyID: c.PolicyID, PolicyVersion: c.PolicyVersion, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: string(p.original.Command), RecordID: record}
	if p.bulkChild != nil {
		b.CorrelationID = string(p.bulkChild.parent)
	}
	intent, err := p.service.requestIntent(canonical, op.OperationID)
	if err != nil {
		return err
	}
	fields, _ := intent.Fields()
	admissionDigest, err := p.original.Admission.commitment()
	if err != nil {
		return err
	}
	fields = append(fields, identity.FeatureField{Name: "scim.admission", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: admissionDigest[:]}})
	if p.bulkChild != nil {
		fields = append(fields, identity.FeatureField{Name: "scim.bulk.child", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: p.bulkChild.row.Fingerprint}})
	}
	// A cycle document rejected before Prepare has no normalized resource to
	// map. Keep its original create command; ApplyFeature proves the external
	// failure and rejects the whole SCC before any resource effect.
	rejectedCycleDocument := p.failedCycleDependency() != nil && p.resource.ID == ""
	if nativeMutation(p.intent.Operation) {
		if withdrawal := p.original.ManagedWithdrawal; withdrawal != nil {
			fields = append(fields, withdrawal.field())
		}
		// The original resource CAS and target-security observation are frozen in
		// the existing preparation. Bind all of them to this exact kernel command;
		// the current projection is neither a journal nor a replay authority.
		original, marshalErr := json.Marshal(p.original)
		if marshalErr != nil {
			return identity.UnavailableError{}
		}
		digest := sha256.Sum256(original)
		clear(original)
		fields = append(fields, identity.FeatureField{Name: "scim.original", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}})
		if p.denialOnly == 0 && !p.group() && p.intent.Operation != scim.UserDelete {
			attributes, err := p.prepareChangedAttributes(ctx)
			if err != nil {
				return err
			}
			p.update = kernel.SCIMUserUpdateIntent{Binding: b, SchemaID: c.FieldSchema.ID, SchemaVersion: c.FieldSchema.Version, ExpectedVersion: p.original.KernelVersion, Attributes: attributes}
			updateFields, err := kernel.SCIMUserUpdateFields(p.update, c.FieldSchema)
			if err != nil {
				return err
			}
			fields = append(fields, updateFields...)
		}
	} else if p.denialOnly == 0 && !p.bootstrap && !p.group() && p.intent.Operation != bulkInvalidChild && !rejectedCycleDocument {
		creationBinding := b
		creationBinding.OperationID = "identity.user.create"
		creationBinding.SchemaID = c.FieldSchema.ID
		creationBinding.SchemaVersion = c.FieldSchema.Version
		creationBinding.RecordID = ""
		updates := []identity.AttributeUpdate{{Name: c.UserNameField, Value: identity.AttributeValue{Kind: identity.AttributeString, Scalar: identity.AttributeScalar{Kind: identity.AttributeString, String: p.resource.Attributes["userName"].(string)}}}}
		if value, ok := p.resource.Attributes["displayName"].(string); ok && c.DisplayNameField != "" {
			updates = append(updates, identity.AttributeUpdate{Name: c.DisplayNameField, Value: identity.AttributeValue{Kind: identity.AttributeString, Scalar: identity.AttributeScalar{Kind: identity.AttributeString, String: value}}})
		}
		prepared, err := c.Fields.Prepare(ctx, identity.AttributePrepareRequest{TenantID: b.TenantID, UserID: b.UserID, SchemaVersion: c.FieldSchema.Version, Updates: updates, Context: p.service.caller("identity.user.create", id, "identity.user")})
		if err != nil {
			return err
		}
		p.creation = identity.CreateUserCommand{Binding: creationBinding, Status: identity.StatusActive, Attributes: prepared}
		creationFields, err := kernel.SCIMUserCreationFields(p.creation)
		if err != nil {
			return err
		}
		fields = append(fields, creationFields...)
		fields = append(fields,
			identity.FeatureField{Name: "scim.resource.version", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.original.Version)}},
			identity.FeatureField{Name: "scim.resource.created-at", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: p.original.At}},
		)
	} else if p.group() {
		fields = append(fields,
			identity.FeatureField{Name: "scim.resource.version", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.original.Version)}},
			identity.FeatureField{Name: "scim.resource.created-at", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: p.original.At}},
		)
	}
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
	if err != nil {
		return err
	}
	spec, _ := p.command.Feature()
	frame, err := json.Marshal(spec)
	if err != nil {
		return identity.UnavailableError{}
	}
	p.effect = sha256.Sum256(frame)
	clear(frame)
	return nil
}

func (p *nativePhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.service == nil || command != p.command || command == (identity.Command{}) || plan.Feature == nil || *plan.Feature != p.registration() || plan.SubjectType != p.subjectType() || plan.SCIMBulkDenial != p.denialOnly || len(plan.Audits) != 1 || plan.Audits[0].EventType != p.auditAction() {
		return identity.InvalidInputError{Field: "scim_command"}
	}
	if p.denialOnly != 0 {
		if plan.Lifecycle != nil || !p.bulkDenialMatches(p.denialOnly) {
			return identity.InvalidInputError{Field: "scim_command"}
		}
	} else if plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle() {
		return identity.InvalidInputError{Field: "scim_command"}
	}
	if p.denialOnly == 0 && (p.intent.Operation == scim.UserReplace || p.intent.Operation == scim.UserPatch) {
		expected := kernel.SCIMUserUpdatePlan{Required: len(p.update.Attributes) > 0, ExpectedVersion: p.update.ExpectedVersion}
		if plan.SCIMUserUpdate == nil || *plan.SCIMUserUpdate != expected {
			return identity.InvalidInputError{Field: "scim_update_plan"}
		}
	} else if plan.SCIMUserUpdate != nil {
		return identity.InvalidInputError{Field: "scim_update_plan"}
	}
	return nil
}

func (p *nativePhase) auditAction() string {
	if p.bulkChild != nil {
		return "identity.scim.bulk_apply_child"
	}
	if p.bulk != nil {
		// Existing custody must rebuild the same plan, even when admission
		// committed before the original reply reached the caller.
		switch p.bulk.preparationSchema {
		case bulkPreparationLegacy:
			return p.operation().OperationID
		case bulkPreparationAuditAdmit, bulkPreparationResourceSchemas, bulkPreparationUserAddresses, bulkPreparationUserEmployment:
			return "identity.scim.bulk_admit"
		default:
			return ""
		}
	}
	return p.operation().OperationID
}

func (p *nativePhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.legacyDeactivation() {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	p.withdrawal = nil
	var withdrawal *managedWithdrawalWork
	if p.original.ManagedWithdrawal != nil {
		var err error
		withdrawal, err = p.lockManagedWithdrawal(ctx, w, command)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	check := p.checkCurrent
	if p.failedCycleDependency() != nil {
		check = p.checkCycleAuthority
	}
	if p.denialOnly == kernel.FeatureFailureSCIMBulkDependency {
		// The exact original graph can be settled under current authority.
		// This no-effect plan must not refresh the original execution window.
		check = func(ctx context.Context, w kernel.Work) error { return p.checkAdmission(ctx, w, p.admission) }
	}
	if err := check(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	c := p.service.config()
	if p.bulk != nil {
		return p.applyBulkAdmission(ctx, w)
	}
	if p.denialOnly != 0 {
		if !p.bulkDenialMatches(p.denialOnly) {
			return identity.FeatureReceipt{}, identity.ForbiddenError{}
		}
		if p.denialOnly == kernel.FeatureFailureSCIMBulkDependency {
			state, err := readBulkDependency(ctx, w, p.bulkChild)
			if err != nil || !state.canFail() {
				return identity.FeatureReceipt{}, identity.UnavailableError{}
			}
		}
		return identity.FeatureReceipt{}, w.DenyFeature(ctx, p, command, p.denialOnly)
	}
	if cycle := p.failedCycleDependency(); cycle != nil {
		if err := requireFailedBulkCycleDependency(ctx, w, cycle); err != nil {
			return identity.FeatureReceipt{}, err
		}
		// The component owner rolls back before retaining every original 424.
		return identity.FeatureReceipt{}, w.DenyFeature(ctx, p, command, kernel.FeatureFailureConflict)
	}
	if p.bootstrap {
		args := append(scopeArgs(c.Scope), c.Credential.id, c.Credential.expected[:], p.service.profile[:], strconv.FormatUint(c.ConnectionVersion, 10), c.CredentialExpiresAt, strconv.FormatUint(p.original.Admission.AuthorizationEpoch, 10), strconv.FormatUint(p.original.Admission.OrganizationCredentialVersion, 10), string(p.original.Command), p.effect[:])
		count, err := w.Exec(ctx, `INSERT INTO scim.connections(tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest) VALUES($1,$2,$3,$4,$5,$6,$7,$8::numeric,'active',$9,$10::numeric,$11::numeric,$12,$13) ON CONFLICT DO NOTHING`, args...)
		if err != nil {
			return identity.FeatureReceipt{}, identity.UnavailableError{}
		}
		if count != 1 {
			return identity.FeatureReceipt{}, identity.ConflictError{}
		}
	} else if p.group() {
		if p.bulkChild != nil {
			if p.hasStaleBulkPrecondition() {
				return identity.FeatureReceipt{}, w.DenyFeature(ctx, p, command, kernel.FeatureFailurePrecondition)
			}
			return p.applyBulkGroupChild(ctx, w)
		}
		return p.applyGroupProjection(ctx, w)
	} else if nativeMutation(p.intent.Operation) {
		if p.bulkChild != nil {
			if err := p.startAcyclicBulkChild(ctx, w); err != nil {
				return identity.FeatureReceipt{}, err
			}
		}
		if err := p.requireOriginalProjection(ctx, w); err != nil {
			return identity.FeatureReceipt{}, err
		}
		if withdrawal != nil {
			if err := p.applyManagedWithdrawal(ctx, w, command, withdrawal); err != nil {
				return identity.FeatureReceipt{}, err
			}
		}
		if p.intent.Operation != scim.UserDelete {
			username, err := scim.UsernameComparisonKey(p.resource.Attributes["userName"].(string))
			if err != nil {
				return identity.FeatureReceipt{}, identity.InvalidInputError{Field: "scim_username"}
			}
			if err := p.requireAvailableUsername(ctx, w, username, sha256.Sum256([]byte(username))); err != nil {
				return identity.FeatureReceipt{}, err
			}
			if len(p.update.Attributes) > 0 {
				if _, err := p.service.updates.Apply(ctx, w, p, command, p.update); err != nil {
					var conflict identity.ConflictError
					if errors.As(err, &conflict) {
						return identity.FeatureReceipt{}, w.DenyFeature(ctx, p, command, kernel.FeatureFailurePrecondition)
					}
					return identity.FeatureReceipt{}, err
				}
				observed, err := w.SCIMUserUpdate(p)
				if err != nil || observed.ID != p.update.Binding.UserID || observed.TenantID != p.update.Binding.TenantID || observed.Status != identity.StatusActive || observed.Version != p.update.ExpectedVersion+1 {
					return identity.FeatureReceipt{}, identity.UnavailableError{}
				}
			}
		}
		receipt, err := p.applyProjectionMutation(ctx, w)
		if err != nil || p.bulkChild == nil {
			return receipt, err
		}
		return p.finishBulkMutation(ctx, w, receipt)
	} else {
		if p.bulkChild != nil {
			if err := p.startAcyclicBulkChild(ctx, w); err != nil {
				return identity.FeatureReceipt{}, err
			}
		}
		username, err := scim.UsernameComparisonKey(p.resource.Attributes["userName"].(string))
		if err != nil {
			return identity.FeatureReceipt{}, identity.InvalidInputError{Field: "scim_username"}
		}
		usernameDigest := sha256.Sum256([]byte(username))
		if err := p.requireAvailableUsername(ctx, w, username, usernameDigest); err != nil {
			return identity.FeatureReceipt{}, err
		}
		if _, err := p.service.domain.Apply(ctx, w, p, command, p.creation); err != nil {
			return identity.FeatureReceipt{}, err
		}
		observed, err := w.SCIMUserCreation(p)
		if err != nil || observed.ID != p.creation.Binding.UserID || observed.Status != identity.StatusActive {
			return identity.FeatureReceipt{}, identity.UnavailableError{}
		}
		wire, err := json.Marshal(p.resource)
		if err != nil || len(wire) > 131072 {
			return identity.FeatureReceipt{}, identity.InvalidInputError{Field: "scim_resource"}
		}
		args := append(scopeArgs(c.Scope), p.resource.ID, string(observed.ID), username, usernameDigest[:], p.resource.ExternalID, wire, string(p.original.Command), p.effect[:])
		count, err := w.Exec(ctx, `INSERT INTO scim.users(tenant_id,organization_id,provider_id,connection_id,resource_id,user_id,username_key,username_digest,external_id,resource,command_id,effect_digest) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT DO NOTHING`, args...)
		if err != nil {
			return identity.FeatureReceipt{}, identity.UnavailableError{}
		}
		if count != 1 {
			return identity.FeatureReceipt{}, identity.ConflictError{}
		}
		if p.bulkChild != nil {
			return p.finishBulkCreate(ctx, w, identity.FeatureReceipt{Operation: p.operation(), AfterVersion: 1})
		}
	}
	return identity.FeatureReceipt{Operation: p.operation(), AfterVersion: 1}, nil
}

func (p *nativePhase) requireAvailableUsername(ctx context.Context, w kernel.Work, username string, digest [32]byte) error {
	args := append(scopeArgs(p.service.config().Scope), digest[:], username, p.original.ID)
	rows, err := w.Query(ctx, `SELECT 1 FROM scim.users WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND username_digest=$5 AND username_key=$6 AND resource_id<>$7 AND deleted_at IS NULL LIMIT 1`, args...)
	if err != nil {
		return identity.UnavailableError{}
	}
	defer rows.Close()
	if rows.Next() {
		rows.Close()
		return w.DenyFeature(ctx, p, p.command, kernel.FeatureFailureUniqueness)
	}
	if rows.Err() != nil {
		return identity.UnavailableError{}
	}
	return nil
}

func (p *nativePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if command != p.command {
		return identity.ForbiddenError{}
	}
	if p.original.ManagedWithdrawal != nil {
		if p.withdrawal == nil {
			return identity.ForbiddenError{}
		}
		if err := p.service.organizations.RequireDirectoryMembershipEffect(ctx, w, p, command, p.withdrawal.update, p.withdrawal.effect); err != nil {
			return err
		}
	}
	if err := p.checkCurrent(ctx, w); err != nil {
		return err
	}
	if p.bulkChild != nil && p.bulkChild.cycle != nil {
		exists, err := p.checkGroupMembers(ctx, w, true)
		if err != nil {
			return err
		}
		if !exists {
			return identity.UnavailableError{}
		}
	}
	return nil
}

func (p *nativePhase) checkCurrent(ctx context.Context, w kernel.Work) error {
	original, err := p.service.restoreAdmission(p.original.Admission, p.original.At)
	if err != nil {
		return identity.ForbiddenError{}
	}
	return p.checkAdmission(ctx, w, original)
}

// Original execution and historical denial reconciliation use the same owner
// fences, but reconciliation uses the separately authenticated current call.
// Neither path may refresh the observation or extend its source deadline.
func (p *nativePhase) checkAdmission(ctx context.Context, w kernel.Work, admission invocation) error {
	c := p.service.config()
	if !liveConnection(ctx, admission.connection) || admission.connection.Scope != c.Scope || admission.directory.Query != c.directoryQuery() {
		return identity.ForbiddenError{}
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, admission.directory); err != nil {
		return err
	}
	if err := p.requireOrganization(ctx, w, admission); err != nil {
		return err
	}
	if err := authoritypg.RequireAuthority(ctx, w, c.authorityScope(), admission.epoch, c.MaximumDuration); err != nil {
		return identity.ForbiddenError{}
	}
	if !p.bootstrap {
		if err := p.requireConnection(ctx, w, admission); err != nil {
			return err
		}
	}
	if p.original.ManagedWithdrawal != nil {
		if err := p.requireManagedProfile(ctx, w); err != nil {
			return err
		}
	}
	if nativeMutation(p.intent.Operation) && !p.group() && (p.denialOnly == 0 || p.original.Current != nil) {
		if err := w.RequireActiveUserStatus(ctx, p, p.originalUserStatus()); err != nil {
			return err
		}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil || !now.Before(admission.connection.AuthorityValidUntil) || !now.Before(c.CredentialExpiresAt) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *nativePhase) executionPlan() (kernel.CommandPlan, error) {
	spec, _ := p.command.Feature()
	b, op := spec.Binding, spec.Operation
	lifecycle := p.lifecycle()
	if lifecycle.EventType == "" && p.denialOnly == 0 {
		return kernel.CommandPlan{}, identity.InvalidInputError{Field: "scim_projection_generation"}
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	action, auditType, auditTarget := p.auditAction(), p.subjectType(), b.RecordID
	if p.bulkChild != nil {
		auditType, auditTarget = "scim_bulk_child", string(b.CommandID)
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: p.original.At, Action: action, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: auditType, ID: auditTarget}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": auditType, "aggregate.id": auditTarget, "aggregate.before_version": strconv.FormatUint(lifecycle.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(lifecycle.AfterVersion, 10), "retention.class": "protected"}})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, p.subjectType(), seed)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	registration := p.registration()
	plan := kernel.CommandPlan{Contributors: p.registry.Descriptors(), Feature: &registration, SubjectType: p.subjectType(), Lifecycle: &lifecycle, Audits: []kernel.AuditPlan{{EventType: action, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}}
	if p.denialOnly != 0 {
		plan.SCIMBulkDenial = p.denialOnly
		plan.Lifecycle = nil
		plan.Contributors = slices.DeleteFunc(plan.Contributors, func(d kernel.ContributorDescriptor) bool { return d.Owner == "outbox/postgres" })
	}
	if p.denialOnly == 0 && (p.intent.Operation == scim.UserReplace || p.intent.Operation == scim.UserPatch) {
		plan.SCIMUserUpdate = &kernel.SCIMUserUpdatePlan{Required: len(p.update.Attributes) > 0, ExpectedVersion: p.update.ExpectedVersion}
	}
	return p.coordinator.PrepareCommandPlan(b, p.command, plan)
}

func (p *nativePhase) execute(ctx context.Context) (result identity.CommandResult, err error) {
	plan, err := p.executionPlan()
	if err != nil {
		return result, err
	}
	spec, _ := p.command.Feature()
	reservation, result, err := p.coordinator.ReserveCommand(ctx, spec.Binding, p.command, plan)
	if err != nil || reservation == (kernel.Reservation{}) {
		return result, err
	}
	work, err := p.coordinator.Begin(ctx, reservation)
	if err != nil {
		return result, err
	}
	defer func() { _, _ = p.coordinator.Abort(work, identity.UnavailableError{}) }()
	result, err = p.coordinator.ApplyFeature(ctx, work, p.command)
	if err != nil {
		return p.coordinator.Abort(work, err)
	}
	return p.coordinator.Commit(work, result)
}

func (p *nativePhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, feature, lifecycle, err := w.FeatureScope(p)
	if err != nil || feature != p.registration() || lifecycle != p.lifecycle() {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	if p.noOpPatch() {
		// The frozen equal-version plan declares no native projection write.
		// This proves only this participant has no domain effect to reconcile;
		// the actual kernel/audit/outbox owners must still prove their effects.
		return kernel.RecoveryNotCommitted, nil
	}
	// Existing exact native effect is positive/ambiguous evidence, never a
	// reconstructed commit receipt. Only the retained kernel journal proves commit.
	sql := `SELECT effect_digest FROM scim.users WHERE command_id=$1`
	if p.bulk != nil {
		sql = bulkRecoverySelect
	} else if p.bootstrap {
		sql = `SELECT effect_digest FROM scim.connections WHERE command_id=$1`
	} else if p.group() {
		sql = `SELECT effect_digest FROM scim.groups WHERE command_id=$1`
	}
	rows, err := w.Query(ctx, sql, string(b.CommandID))
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return kernel.RecoveryUnknown, identity.UnavailableError{}
		}
		if nativeMutation(p.intent.Operation) {
			rows.Close()
			return p.recoverOriginalProjection(ctx, w)
		}
		return kernel.RecoveryNotCommitted, nil
	}
	return kernel.RecoveryUnknown, nil
}
