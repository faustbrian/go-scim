package scimpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"reflect"
	"strconv"
	"strings"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// ConnectionDeletionBulkProgressScope binds a checkpoint to the original
// pending admission and expected progress revision, not a caller-chosen cursor.
type ConnectionDeletionBulkProgressScope struct {
	Inventory        ConnectionDeletionBulkScope
	ExpectedRevision uint64
}

// ConnectionDeletionBulkProgress records a contiguous terminal prefix of the
// retained Bulk workload. Exhausted means this scan has no remaining Bulk
// parents; it does not acknowledge a consumer or settle the cascade.
type ConnectionDeletionBulkProgress struct {
	Revision  uint64
	After     identity.CommandID
	BlockedOn identity.CommandID
	CommandID identity.CommandID
	Exhausted bool
}

// ConnectionDeletionBulkProgressOperation identifies the SCIM checkpoint command.
func ConnectionDeletionBulkProgressOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete.bulk-progress",
		SchemaID: "scim-connection-delete-bulk-progress-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
		SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential}
}

// ConnectionDeletionBulkProgressDescriptor identifies the registered native owner.
func ConnectionDeletionBulkProgressDescriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion-bulk-progress", Version: 1}
}

// RecordID identifies the revision stream for one original pending admission.
// It returns an empty string for invalid scope.
func (s ConnectionDeletionBulkProgressScope) RecordID() string {
	i := s.Inventory
	if !i.valid() {
		return ""
	}
	c := i.Connection
	input := strings.Join([]string{"scim-connection-deletion-bulk-progress-v1", string(c.TenantID),
		string(c.OrganizationID), string(c.ProviderID), string(c.ProviderConnectionID), string(i.CascadeID),
		strconv.FormatUint(i.Generation, 10), strconv.FormatUint(i.AggregateVersion, 10), i.TriggerEventID}, "\x00")
	id := sha256.Sum256([]byte(input))
	return hex.EncodeToString(id[:])
}

// Transition advances only the checkpoint revision, not the deletion state.
func (s ConnectionDeletionBulkProgressScope) Transition() kernel.LifecyclePlan {
	if !s.Inventory.valid() || s.ExpectedRevision >= math.MaxInt64 {
		return kernel.LifecyclePlan{}
	}
	return kernel.LifecyclePlan{EventType: "scim.connection_deletion_bulk_progressed.v1",
		BeforeVersion: s.ExpectedRevision, AfterVersion: s.ExpectedRevision + 1}
}

// Fields binds the original admission and compare-and-swap revision into the
// feature command.
func (s ConnectionDeletionBulkProgressScope) Fields() ([]identity.FeatureField, error) {
	if s.Transition() == (kernel.LifecyclePlan{}) {
		return nil, ErrInvalidConfiguration
	}
	return append(s.Inventory.featureFields(),
		identity.FeatureField{Name: "connection-deletion.bulk-revision", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.ExpectedRevision}}), nil
}

func (i ConnectionDeletionBulkScope) featureFields() []identity.FeatureField {
	c := i.Connection
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	number := func(name string, value uint64) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}}
	}
	return []identity.FeatureField{
		text("connection-deletion.tenant", string(c.TenantID)),
		text("connection-deletion.organization", string(c.OrganizationID)),
		text("connection-deletion.provider", string(c.ProviderID)),
		text("connection-deletion.connection", string(c.ProviderConnectionID)),
		text("connection-deletion.cascade", string(i.CascadeID)),
		text("connection-deletion.trigger-event", i.TriggerEventID),
		number("connection-deletion.generation", i.Generation),
		number("connection-deletion.aggregate-version", i.AggregateVersion),
	}
}

// AdvanceConnectionDeletionBulkProgress checkpoints at most one bounded page
// using the registered native command's open Work transaction. It stops at the
// first incomplete parent. Conflict means the revision is stale, exhausted,
// or the scan has not advanced since recording its current blocker. The owner
// must invoke RequireConnectionDeletionBulkProgress at its commit fence.
func (s *ManagedConnectionService) AdvanceConnectionDeletionBulkProgress(ctx context.Context, w kernel.Work,
	owner kernel.FeatureExecutionContributor, command identity.Command, scope ConnectionDeletionBulkProgressScope,
	current organization.CredentialAuthorityObservation) (ConnectionDeletionBulkProgress, error) {
	return s.advanceConnectionDeletionBulkProgress(ctx, w, owner, command, scope, func() (identity.CommandBinding, error) {
		return s.requireConnectionDeletionBulkProgressAuthority(ctx, w, owner, command, scope, current)
	})
}

// bulkProgressFence fences the caller's authority for one bulk progress
// checkpoint in its Work and returns the command's binding.
type bulkProgressFence func() (identity.CommandBinding, error)

func (s *ManagedConnectionService) advanceConnectionDeletionBulkProgress(ctx context.Context, w kernel.Work,
	owner kernel.FeatureExecutionContributor, command identity.Command, scope ConnectionDeletionBulkProgressScope,
	fence bulkProgressFence) (ConnectionDeletionBulkProgress, error) {
	var zero ConnectionDeletionBulkProgress
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	binding, err := fence()
	if err != nil {
		return zero, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	rows, err := w.Query(ctx, connectionDeletionBulkProgressLockSQL, append(scope.Inventory.args(), int64(math.MaxInt64))...)
	before, err := readConnectionDeletionBulkProgress(ctx, rows, err)
	if err != nil {
		return zero, err
	}
	if before.Revision != scope.ExpectedRevision || before.Exhausted {
		return zero, identity.ConflictError{}
	}
	rows, err = w.Query(ctx, observeConnectionDeletionBulkSQL,
		append(scope.Inventory.args(), string(before.After), int64(connectionDeletionBulkPageMaximum)+1)...)
	page, err := readConnectionDeletionBulkPage(ctx, rows, err, before.After, connectionDeletionBulkPageMaximum)
	if err != nil {
		return zero, err
	}
	if before.BlockedOn != "" && (len(page.Parents) == 0 || page.Parents[0].CommandID != before.BlockedOn) {
		return zero, identity.UnavailableError{}
	}
	after := nextConnectionDeletionBulkProgress(before, page, binding.CommandID)
	if after.After == before.After && after.BlockedOn == before.BlockedOn && !after.Exhausted {
		return zero, identity.ConflictError{}
	}
	beforeRevision, err := bigintArgument(before.Revision)
	if err != nil {
		return zero, err
	}
	afterRevision, err := bigintArgument(after.Revision)
	if err != nil {
		return zero, err
	}
	n, err := w.Exec(ctx, connectionDeletionBulkProgressInsertSQL, string(scope.Inventory.CascadeID),
		strconv.FormatUint(scope.Inventory.Generation, 10), beforeRevision, afterRevision,
		string(after.After), string(after.BlockedOn), after.Exhausted, string(after.CommandID))
	if err != nil {
		return zero, managedConnectionReadError(ctx, err)
	}
	if n != 1 {
		return zero, identity.ConflictError{}
	}
	return after, nil
}

func nextConnectionDeletionBulkProgress(before ConnectionDeletionBulkProgress, page ConnectionDeletionBulkPage, command identity.CommandID) ConnectionDeletionBulkProgress {
	after := ConnectionDeletionBulkProgress{Revision: before.Revision + 1, After: before.After, CommandID: command}
	for _, parent := range page.Parents {
		if parent.Incomplete {
			after.BlockedOn = parent.CommandID
			return after
		}
		after.After = parent.CommandID
	}
	after.Exhausted = page.NextAfter == ""
	return after
}

// RequireConnectionDeletionBulkProgress rechecks the original authority
// and result before the native owner commits the same Work transaction.
func (s *ManagedConnectionService) RequireConnectionDeletionBulkProgress(ctx context.Context, w kernel.Work,
	owner kernel.FeatureExecutionContributor, command identity.Command, scope ConnectionDeletionBulkProgressScope,
	current organization.CredentialAuthorityObservation, after ConnectionDeletionBulkProgress) error {
	return s.requireConnectionDeletionBulkProgress(ctx, w, scope, after, func() (identity.CommandBinding, error) {
		return s.requireConnectionDeletionBulkProgressAuthority(ctx, w, owner, command, scope, current)
	})
}

func (s *ManagedConnectionService) requireConnectionDeletionBulkProgress(ctx context.Context, w kernel.Work,
	scope ConnectionDeletionBulkProgressScope, after ConnectionDeletionBulkProgress, fence bulkProgressFence) error {
	binding, err := fence()
	if err != nil {
		return err
	}
	if after.CommandID != binding.CommandID || after.Revision != scope.ExpectedRevision+1 {
		return identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	revision, err := bigintArgument(after.Revision)
	if err != nil {
		return err
	}
	rows, err := w.Query(ctx, connectionDeletionBulkProgressReadSQL, append(scope.Inventory.args(), revision)...)
	stored, err := readConnectionDeletionBulkProgress(ctx, rows, err)
	if err != nil {
		return err
	}
	if stored != after {
		return identity.ConflictError{}
	}
	return nil
}

func (s *ManagedConnectionService) requireConnectionDeletionBulkProgressAuthority(ctx context.Context, w kernel.Work,
	owner kernel.FeatureExecutionContributor, command identity.Command, scope ConnectionDeletionBulkProgressScope,
	current organization.CredentialAuthorityObservation) (identity.CommandBinding, error) {
	var zero identity.CommandBinding
	if ctx == nil || s == nil || s.pool == nil || s.writer == nil || s.organizations == nil || scope.Transition() == (kernel.LifecyclePlan{}) {
		return zero, ErrInvalidConfiguration
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	binding, registered, transition, err := w.FeatureScope(owner)
	spec, present := command.Feature()
	c := scope.Inventory.Connection
	if err != nil || !present || spec.Binding != binding || !matchesConnectionDeletionBulkProgressOwner(scope, binding, registered, transition) ||
		spec.Operation != registered.Operation || current.TenantID != c.TenantID || current.OrganizationID != c.OrganizationID ||
		current.Actor.UserID != binding.UserID || !current.Actor.Active ||
		(current.Actor.Role != organization.RoleOwner && current.Actor.Role != organization.RoleAdministrator) ||
		!matchesConnectionDeletionBulkProgressFields(scope, spec.Fields) {
		return zero, identity.ForbiddenError{}
	}
	if _, ok := owner.(kernel.FeatureCommitContributor); !ok {
		return zero, identity.ForbiddenError{}
	}
	if err := s.organizations.RequireCredentialAuthority(ctx, w, owner, current); err != nil {
		return zero, err
	}
	return binding, nil
}

func matchesConnectionDeletionBulkProgressOwner(scope ConnectionDeletionBulkProgressScope, binding identity.CommandBinding,
	registered kernel.FeatureRegistration, transition kernel.LifecyclePlan) bool {
	return binding.TenantID == scope.Inventory.Connection.TenantID && binding.RecordID == scope.RecordID() &&
		binding.ActorKind == authorization.SubjectUser && binding.UserID != "" && binding.ActorID == identity.ActorID(binding.UserID) &&
		registered.Contributor == ConnectionDeletionBulkProgressDescriptor() && registered.Operation == ConnectionDeletionBulkProgressOperation() &&
		transition == scope.Transition()
}

func matchesConnectionDeletionBulkProgressFields(scope ConnectionDeletionBulkProgressScope, fields []identity.FeatureField) bool {
	want, err := scope.Fields()
	if err != nil || len(fields) != len(want) {
		return false
	}
	for _, expected := range want {
		found := false
		for _, actual := range fields {
			if actual.Name == expected.Name {
				if found || !reflect.DeepEqual(actual.Value, expected.Value) {
					return false
				}
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// RecoverConnectionDeletionBulkProgress proves the original checkpoint for
// the supplied recovery invocation, never whatever revision is current.
func (s *ManagedConnectionService) RecoverConnectionDeletionBulkProgress(ctx context.Context, w kernel.RecoveryWork,
	owner kernel.FeatureExecutionContributor, scope ConnectionDeletionBulkProgressScope) (kernel.RecoveryStatus, error) {
	if ctx == nil || s == nil || s.pool == nil || scope.Transition() == (kernel.LifecyclePlan{}) {
		return kernel.RecoveryUnknown, ErrInvalidConfiguration
	}
	binding, registered, transition, err := w.FeatureScope(owner)
	if err != nil || !matchesConnectionDeletionBulkProgressOwner(scope, binding, registered, transition) &&
		!matchesOrganizationDeletionBulkProgressOwner(scope, binding, registered, transition) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	next := scope.ExpectedRevision + 1
	revision, err := bigintArgument(next)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	rows, err := w.Query(ctx, connectionDeletionBulkProgressReadSQL, append(scope.Inventory.args(), revision)...)
	stored, err := readConnectionDeletionBulkProgress(ctx, rows, err)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if stored.Revision == next && stored.CommandID == binding.CommandID {
		return kernel.RecoveryCommitted, nil
	}
	if stored.Revision >= scope.ExpectedRevision && stored.CommandID != binding.CommandID {
		return kernel.RecoveryNotCommitted, nil
	}
	return kernel.RecoveryUnknown, nil
}

// ReadConnectionDeletionBulkProgress reads the latest checkpoint for trusted
// native consumers already authorized for the exact admitted deletion.
func (s *ManagedConnectionService) ReadConnectionDeletionBulkProgress(ctx context.Context, scope ConnectionDeletionBulkScope) (ConnectionDeletionBulkProgress, error) {
	if ctx == nil || s == nil || s.pool == nil || s.writer == nil {
		return ConnectionDeletionBulkProgress{}, ErrInvalidConfiguration
	}
	if !scope.valid() {
		return ConnectionDeletionBulkProgress{}, identity.InvalidInputError{Field: "scim_deletion_bulk_progress"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	rows, err := s.pool.Raw().Query(ctx, connectionDeletionBulkProgressReadSQL, append(scope.args(), int64(math.MaxInt64))...)
	return readConnectionDeletionBulkProgress(ctx, rows, err)
}

func readConnectionDeletionBulkProgress(ctx context.Context, rows connectionInventoryRows, err error) (ConnectionDeletionBulkProgress, error) {
	var out ConnectionDeletionBulkProgress
	err = readSingleSSOProviderSettlementRow(rows, err, func(row settlementRow) error {
		var revision int64
		var after, blocker, command string
		if err := row.Scan(&revision, &after, &blocker, &out.Exhausted, &command); err != nil {
			return err
		}
		if revision < 0 {
			return identity.UnavailableError{}
		}
		out.Revision = uint64(revision)
		out.After, out.BlockedOn, out.CommandID = identity.CommandID(after), identity.CommandID(blocker), identity.CommandID(command)
		if !validConnectionDeletionBulkProgress(out) {
			return identity.UnavailableError{}
		}
		return nil
	})
	if err != nil {
		return ConnectionDeletionBulkProgress{}, managedConnectionReadError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return ConnectionDeletionBulkProgress{}, err
	}
	return out, nil
}

func validConnectionDeletionBulkProgress(p ConnectionDeletionBulkProgress) bool {
	if p.Revision == 0 {
		return p == (ConnectionDeletionBulkProgress{})
	}
	_, commandErr := identity.ParseCommandID(string(p.CommandID))
	_, afterErr := identity.ParseCommandID(string(p.After))
	_, blockerErr := identity.ParseCommandID(string(p.BlockedOn))
	return commandErr == nil && (p.After == "" || afterErr == nil) &&
		(p.BlockedOn == "" || blockerErr == nil && p.BlockedOn > p.After && !p.Exhausted) &&
		(p.After != "" || p.BlockedOn != "" || p.Exhausted)
}

const connectionDeletionBulkProgressTargetSQL = `WITH target AS MATERIALIZED (
 SELECT d.cascade_id,d.generation FROM scim.connections c
 JOIN scim.connection_delete_cascades d USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE c.tenant_id=$1 AND c.organization_id=$2 AND c.provider_id=$3 AND c.connection_id=$4
 AND d.cascade_id=$5 AND d.generation=$6::numeric AND d.aggregate_version=$7::numeric
 AND d.trigger_event_id=$8 AND d.trigger_schema_version=1 AND d.state='pending'
 AND c.state='deletion-pending' AND c.version=d.aggregate_version AND c.command_id=d.command_id`

const connectionDeletionBulkProgressProjectionSQL = `)
 SELECT COALESCE(p.revision,0),COALESCE(p.after_parent_id,''),COALESCE(p.blocked_parent_id,''),
        COALESCE(p.exhausted,false),COALESCE(p.command_id,'')
 FROM target t LEFT JOIN LATERAL (
  SELECT revision,after_parent_id,blocked_parent_id,exhausted,command_id FROM scim.connection_delete_bulk_progress
  WHERE cascade_id=t.cascade_id AND generation=t.generation AND revision<=$9::bigint
  ORDER BY revision DESC LIMIT 1
 ) p ON true`

const connectionDeletionBulkProgressReadSQL = connectionDeletionBulkProgressTargetSQL + connectionDeletionBulkProgressProjectionSQL
const connectionDeletionBulkProgressLockSQL = connectionDeletionBulkProgressTargetSQL + " FOR SHARE OF c,d" + connectionDeletionBulkProgressProjectionSQL

const connectionDeletionBulkProgressInsertSQL = `INSERT INTO scim.connection_delete_bulk_progress
 (cascade_id,generation,revision,after_parent_id,blocked_parent_id,exhausted,command_id)
 SELECT $1,$2::numeric,$4::bigint,$5,$6,$7,$8
 WHERE $4::bigint=$3::bigint+1 AND COALESCE((
  SELECT revision FROM scim.connection_delete_bulk_progress
  WHERE cascade_id=$1 AND generation=$2::numeric ORDER BY revision DESC LIMIT 1
 ),0)=$3::bigint ON CONFLICT DO NOTHING`

// requireOrganizationDeletionBulkProgressAuthority fences an organization
// deletion service actor's bulk progress checkpoint: the exact service
// record operation and contributor, the connection as record at its
// unchanged version, a service actor with no user and the checkpoint's own
// fields. The worker fences the pending organization deletion itself.
func (s *ManagedConnectionService) requireOrganizationDeletionBulkProgressAuthority(ctx context.Context, w kernel.Work,
	owner kernel.FeatureExecutionContributor, command identity.Command, scope ConnectionDeletionBulkProgressScope) (identity.CommandBinding, error) {
	var zero identity.CommandBinding
	if ctx == nil || s == nil || s.pool == nil || scope.Transition() == (kernel.LifecyclePlan{}) {
		return zero, ErrInvalidConfiguration
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	binding, registered, transition, err := w.FeatureScope(owner)
	spec, present := command.Feature()
	c, version := scope.Inventory.Connection, scope.Inventory.AggregateVersion
	op := organizationDeletionStepOperation("bulk-progress")
	if err != nil || !present || spec.Binding != binding || spec.Operation != op ||
		registered != (kernel.FeatureRegistration{Contributor: kernel.SCIMConnectionOrganizationDeletionDescriptor(), Operation: op}) ||
		transition != (kernel.LifecyclePlan{EventType: organizationDeletionStepEvent("bulk-progress"), BeforeVersion: version, AfterVersion: version}) ||
		binding.TenantID != c.TenantID || binding.RecordID != string(c.ProviderConnectionID) ||
		binding.ActorKind != authorization.SubjectServiceAccount || binding.UserID != "" || binding.ActorID == "" ||
		!matchesConnectionDeletionBulkProgressFields(scope, spec.Fields) {
		return zero, identity.ForbiddenError{}
	}
	if _, ok := owner.(kernel.FeatureCommitContributor); !ok {
		return zero, identity.ForbiddenError{}
	}
	return binding, nil
}

// matchesOrganizationDeletionBulkProgressOwner reports the organization
// deletion service actor's bulk progress registration for scope.
func matchesOrganizationDeletionBulkProgressOwner(scope ConnectionDeletionBulkProgressScope, binding identity.CommandBinding,
	registered kernel.FeatureRegistration, transition kernel.LifecyclePlan) bool {
	c, version, op := scope.Inventory.Connection, scope.Inventory.AggregateVersion, organizationDeletionStepOperation("bulk-progress")
	return binding.TenantID == c.TenantID && binding.RecordID == string(c.ProviderConnectionID) &&
		binding.ActorKind == authorization.SubjectServiceAccount && binding.UserID == "" && binding.ActorID != "" &&
		registered == (kernel.FeatureRegistration{Contributor: kernel.SCIMConnectionOrganizationDeletionDescriptor(), Operation: op}) &&
		transition == (kernel.LifecyclePlan{EventType: organizationDeletionStepEvent("bulk-progress"), BeforeVersion: version, AfterVersion: version})
}
