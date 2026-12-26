package scimpostgres

import (
	"context"
	"crypto/sha256"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// ConnectionDeletionPrivacyAdministrator is the separately selected policy
// action for a SCIM hold decision. Managed organization authority alone never
// grants this action.
const ConnectionDeletionPrivacyAdministrator authorization.Action = "privacy-administrator"

// ConnectionDeletionHoldState identifies an explicit current decision. Zero
// represents no recorded decision and is not a valid write or permission.
type ConnectionDeletionHoldState string

const (
	// ConnectionDeletionHoldHeld prohibits hard deletion.
	ConnectionDeletionHoldHeld ConnectionDeletionHoldState = "held"
	// ConnectionDeletionHoldClear records an explicit assessment or release
	// from the selected privacy authority. It does not authorize erasure.
	ConnectionDeletionHoldClear ConnectionDeletionHoldState = "clear"
)

// ConnectionDeletionHoldRequest identifies one original pending deletion and
// exact preceding hold revision. Revision zero selects the original admission.
// AuthorityRef must be a non-personal opaque reference (stored only as its
// digest). ReasonCode is a short safe policy code, not a free-form case note.
type ConnectionDeletionHoldRequest struct {
	Scope            ConnectionDeletionBulkScope
	ExpectedRevision uint64
	State            ConnectionDeletionHoldState
	AuthorityRef     string
	ReasonCode       string
}

func (ConnectionDeletionHoldRequest) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "scimpostgres.ConnectionDeletionHoldRequest(redacted)")
}

// ConnectionDeletionHoldResult is one committed historical decision. A replay
// may return a prior revision; the result never proves the current hold for an
// erasure command and cannot complete deletion.
type ConnectionDeletionHoldResult struct {
	CommandID identity.CommandID
	Revision  uint64
	State     ConnectionDeletionHoldState
}

// WithConnectionDeletionHoldDecisions selects the audited native hold command
// on a copy. Install ConnectionDeletionHoldDecisionMigrationSource first.
// Supply a dedicated trusted policy for the named privacy-administrator action
// on exact tenant, connection and revision, bound to this service's policy
// revision. The composition owner must advance the same kernel actor
// authorization version when its effective privacy permission changes. The
// native transaction fences that version and the original session; it never
// calls the host policy while holding connection locks.
func (s *ManagedConnectionService) WithConnectionDeletionHoldDecisions(privacy authorization.Service) (*ManagedConnectionService, error) {
	if s == nil || s.writer == nil || privacy == nil {
		return nil, ErrInvalidConfiguration
	}
	copy := *s
	copy.deletionHoldPolicy = privacy
	return &copy, nil
}

// RecordConnectionDeletionHold records one new exact revision, preserving the
// original admitted hold snapshot. A fresh managed org administrator must also
// have the separately configured privacy-administrator permission. Retry an
// uncertain outcome with the original current session, request and key; use a
// new key after known noncommit. Replay checks current authority, but returns
// original decision metadata and never performs additional work.
//
// This command does not erase data, reactivate provisioning, acknowledge
// cleanup, set an implicit expiry, or terminalize the aggregate.
func (s *ManagedConnectionService) RecordConnectionDeletionHold(ctx context.Context, auth organization.Authentication,
	request ConnectionDeletionHoldRequest, key identity.IdempotencyKey,
) (ConnectionDeletionHoldResult, error) {
	return s.recordConnectionDeletionHold(ctx, adminDeletionCaller{auth: auth}, request, key)
}

func (s *ManagedConnectionService) recordConnectionDeletionHold(ctx context.Context, caller deletionCaller,
	request ConnectionDeletionHoldRequest, key identity.IdempotencyKey,
) (ConnectionDeletionHoldResult, error) {
	var zero ConnectionDeletionHoldResult
	if ctx == nil || s == nil || s.writer == nil || key == (identity.IdempotencyKey{}) {
		return zero, ErrInvalidConfiguration
	}
	if s.deletionHoldPolicy == nil {
		return zero, identity.ForbiddenError{}
	}
	if !request.Scope.valid() || request.ExpectedRevision >= math.MaxInt64 || !validDeletionHoldState(request.State) ||
		!validDeletionHoldCode(request.AuthorityRef, 128) || !validDeletionHoldCode(request.ReasonCode, 64) {
		return zero, identity.InvalidInputError{Field: "scim_deletion_hold"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	scope := ConnectionDeletionBulkProgressScope{Inventory: request.Scope, ExpectedRevision: request.ExpectedRevision}
	worker, err := caller.worker(ctx, s, scope)
	if err != nil {
		return zero, err
	}
	hold := &managedDeletionHold{
		state: request.State, reasonCode: request.ReasonCode,
		authorityDigest: sha256.Sum256([]byte("scim-deletion-hold-authority-v1\x00" + request.AuthorityRef)),
	}
	worker.holdDecision = hold
	if err := worker.authorizeHoldDecision(ctx); err != nil {
		return zero, err
	}
	fields := append(scope.Inventory.featureFields(),
		identity.FeatureField{Name: "connection-deletion.hold-revision", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: scope.ExpectedRevision}},
		identity.FeatureField{Name: "connection-deletion.hold-state", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(hold.state)}},
		identity.FeatureField{Name: "connection-deletion.hold-authority", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: hold.authorityDigest[:]}},
		identity.FeatureField{Name: "connection-deletion.hold-reason", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: hold.reasonCode}})
	command, err := worker.run(ctx, key, fields)
	if err != nil {
		return zero, err
	}
	args, err := worker.deletionHoldReadArgs(scope.ExpectedRevision + 1)
	if err != nil {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	rows, err := s.pool.Raw().Query(ctx, connectionDeletionHoldReadSQL, args...)
	if err != nil {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	defer rows.Close()
	record, err := readConnectionDeletionHold(ctx, rows, nil)
	if err != nil || !worker.matchesHoldDecision(record, command.CommandID) {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	if err := caller.recheck(ctx, worker); err != nil {
		return zero, err
	}
	if err := worker.authorizeHoldDecision(ctx); err != nil {
		return zero, err
	}
	return record.result, nil
}

func validDeletionHoldState(s ConnectionDeletionHoldState) bool {
	return s == ConnectionDeletionHoldHeld || s == ConnectionDeletionHoldClear
}

func validDeletionHoldCode(s string, limit int) bool {
	if len(s) == 0 || len(s) > limit {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '_' || c == '-' || c == ':' || c == '.' || c == '/') {
			return false
		}
	}
	return true
}

type managedDeletionHold struct {
	state           ConnectionDeletionHoldState
	reasonCode      string
	authorityDigest [32]byte
}

type connectionDeletionHoldRecord struct {
	result          ConnectionDeletionHoldResult
	reasonCode      string
	authorityDigest [32]byte
}

func (p *managedBulkProgressWorker) authorizeHoldDecision(ctx context.Context) (err error) {
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
	}()
	if err := p.actor.fresh(time.Now().UTC()); err != nil {
		return err
	}
	version, err := p.actor.authorizationVersion()
	if err != nil {
		return err
	}
	_, actor, kind := p.actor.subject()
	boundedScope := p.scope.Inventory
	revision := authorization.Revision(p.service.config.PolicyVersion)
	decision, err := p.service.deletionHoldPolicy.Decide(ctx, authorization.DecisionContext{
		PolicyRevision: revision,
		Request: authorization.Request{
			Action:  ConnectionDeletionPrivacyAdministrator,
			Tenant:  authorization.TenantID(p.actor.tenant()),
			Subject: authorization.Subject{Kind: kind, ID: authorization.SubjectID(actor)},
			Resource: authorization.Resource{Type: "scim_connection", ID: authorization.ResourceID(boundedScope.Connection.ProviderConnectionID),
				Attributes: authorization.Attributes{
					"scim.organization":      authorization.StringValue(string(boundedScope.Connection.OrganizationID)),
					"scim.provider":          authorization.StringValue(string(boundedScope.Connection.ProviderID)),
					"scim.cascade-id":        authorization.StringValue(string(boundedScope.CascadeID)),
					"scim.generation":        authorization.StringValue(strconv.FormatUint(boundedScope.Generation, 10)),
					"scim.aggregate-version": authorization.StringValue(strconv.FormatUint(boundedScope.AggregateVersion, 10)),
					"scim.trigger-event":     authorization.StringValue(boundedScope.TriggerEventID),
					"scim.hold-revision":     authorization.StringValue(strconv.FormatUint(p.scope.ExpectedRevision, 10)),
					"scim.hold-state":        authorization.StringValue(string(p.holdDecision.state)),
					"scim.hold-reason":       authorization.StringValue(p.holdDecision.reasonCode),
				}},
			Attributes: authorization.Attributes{
				"scim.actor-authorization-version": authorization.StringValue(strconv.FormatUint(version, 10)),
				"scim.hold-authority-digest":       authorization.StringValue(fmt.Sprintf("%x", p.holdDecision.authorityDigest)),
			},
			Environment: authorization.Environment{Time: time.Now().UTC()},
		},
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return identity.UnavailableError{}
	}
	if decision.Outcome != authorization.Allow || decision.Revision != revision {
		return identity.ForbiddenError{}
	}
	return nil
}

func connectionDeletionHoldOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete.hold-decision",
		SchemaID: "scim-connection-delete-hold-decision-v1", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectUser,
		RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequential}
}

const connectionDeletionHoldAdmissionWhere = ` WHERE d.tenant_id=$1 AND d.organization_id=$2 AND d.provider_id=$3 AND d.connection_id=$4
 AND d.cascade_id=$5 AND d.generation=$6::numeric AND d.aggregate_version=$7::numeric AND d.trigger_event_id=$8
 AND d.trigger_schema_version=1 AND d.manifest_version='identity-lifecycle-consumers-v1'
 AND d.required_consumers->'scim'='1'::jsonb`

const connectionDeletionHoldLockSQL = `SELECT d.legal_hold IS TRUE
 FROM scim.connection_delete_cascades d JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)` + connectionDeletionHoldAdmissionWhere + `
 AND d.state='pending' AND c.state='deletion-pending' AND c.version=d.aggregate_version AND c.command_id=d.command_id
 FOR UPDATE OF c FOR SHARE OF d`

// Resolve the exact admission before seeking its latest matching revision.
// A flat join with ORDER BY/LIMIT can drive from the revision index and scan
// the entire history when a selector such as the tenant does not match.
const connectionDeletionHoldReadSQL = `WITH target AS MATERIALIZED (
 SELECT d.cascade_id,d.generation FROM scim.connection_delete_cascades d` + connectionDeletionHoldAdmissionWhere + `
)
 SELECT h.revision,h.command_id,h.state,h.authority_digest,h.reason_code
 FROM target t CROSS JOIN LATERAL (
  SELECT revision,command_id,state,authority_digest,reason_code FROM scim.connection_delete_hold_decisions
  WHERE cascade_id=t.cascade_id AND generation=t.generation AND revision<=$9::bigint
  ORDER BY revision DESC LIMIT 1
 ) h`

const connectionDeletionHoldInsertSQL = `INSERT INTO scim.connection_delete_hold_decisions
 (cascade_id,generation,revision,command_id,state,authority_digest,reason_code,recorded_at)
 VALUES($1,$2::numeric,$3,$4,$5,$6,$7,$8) ON CONFLICT(cascade_id,generation,revision) DO NOTHING`

func (p *managedBulkProgressWorker) latestDeletionHoldReadArgs() []any {
	return append(p.scope.Inventory.args(), int64(math.MaxInt64))
}

func (p *managedBulkProgressWorker) deletionHoldReadArgs(revision uint64) ([]any, error) {
	bound, err := bigintArgument(revision)
	if err != nil {
		return nil, err
	}
	return append(p.scope.Inventory.args(), bound), nil
}

func readConnectionDeletionHold(ctx context.Context, rows connectionInventoryRows, err error) (connectionDeletionHoldRecord, error) {
	var zero connectionDeletionHoldRecord
	if err != nil {
		return zero, managedConnectionReadError(ctx, err)
	}
	defer rows.Close()
	if !rows.Next() {
		return zero, rows.Err()
	}
	var revision int64
	var command, state, reason string
	var digest []byte
	if err := rows.Scan(&revision, &command, &state, &digest, &reason); err != nil || rows.Next() || rows.Err() != nil ||
		revision <= 0 || digest == nil || len(digest) != sha256.Size || !validDeletionHoldCode(reason, 64) {
		return zero, identity.UnavailableError{}
	}
	id, err := identity.ParseCommandID(command)
	value := ConnectionDeletionHoldState(state)
	if err != nil || !validDeletionHoldState(value) {
		return zero, identity.UnavailableError{}
	}
	return connectionDeletionHoldRecord{
		result:     ConnectionDeletionHoldResult{CommandID: id, Revision: uint64(revision), State: value},
		reasonCode: reason, authorityDigest: [32]byte(digest),
	}, nil
}

func (p *managedBulkProgressWorker) lockDeletionHold(ctx context.Context, w kernel.Work) (bool, error) {
	rows, err := w.Query(ctx, connectionDeletionHoldLockSQL, p.scope.Inventory.args()...)
	var originallyHeld bool
	err = readSingleSSOProviderSettlementRow(rows, err, func(row settlementRow) error {
		return row.Scan(&originallyHeld)
	})
	if err != nil {
		return false, managedConnectionReadError(ctx, err)
	}
	return originallyHeld, nil
}

func (p *managedBulkProgressWorker) applyDeletionHold(ctx context.Context, w kernel.Work) error {
	originallyHeld, err := p.lockDeletionHold(ctx, w)
	if err != nil {
		return err
	}
	// Read in a separate statement after the connection lock. At READ
	// COMMITTED a statement that waits for that lock could have an older
	// snapshot of the separate hold history.
	rows, err := w.Query(ctx, connectionDeletionHoldReadSQL, p.latestDeletionHoldReadArgs()...)
	latest, err := readConnectionDeletionHold(ctx, rows, err)
	if err != nil {
		return err
	}
	previous := latest.result.State
	if latest.result.Revision == 0 && originallyHeld {
		previous = ConnectionDeletionHoldHeld
	}
	hold := p.holdDecision
	if latest.result.Revision != p.scope.ExpectedRevision || hold.state == previous {
		return identity.ConflictError{}
	}
	at, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	revision, err := bigintArgument(p.scope.ExpectedRevision + 1)
	if err != nil {
		return err
	}
	scope := p.scope.Inventory
	n, err := w.Exec(ctx, connectionDeletionHoldInsertSQL, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		revision, string(p.input.CommandID), string(hold.state),
		hold.authorityDigest[:], hold.reasonCode, time.UnixMicro(at.UnixMicro()).UTC())
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	return nil
}

func (p *managedBulkProgressWorker) matchesHoldDecision(record connectionDeletionHoldRecord, command identity.CommandID) bool {
	hold := p.holdDecision
	return record.result.Revision == p.scope.ExpectedRevision+1 && record.result.CommandID == command && record.result.State == hold.state &&
		record.authorityDigest == hold.authorityDigest && record.reasonCode == hold.reasonCode
}

func (p *managedBulkProgressWorker) requireDeletionHold(ctx context.Context, w kernel.Work) error {
	if _, err := p.lockDeletionHold(ctx, w); err != nil {
		return err
	}
	rows, err := w.Query(ctx, connectionDeletionHoldReadSQL, p.latestDeletionHoldReadArgs()...)
	record, err := readConnectionDeletionHold(ctx, rows, err)
	if err != nil {
		return err
	}
	if !p.matchesHoldDecision(record, p.input.CommandID) {
		return identity.ConflictError{}
	}
	return nil
}

func (p *managedBulkProgressWorker) recoverDeletionHold(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	binding, registration, transition, err := w.FeatureScope(p)
	_, expected := p.lifecycle()
	if err != nil || binding != p.binding(p.input.CommandID) || registration != p.registration() || transition != expected {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	args, err := p.deletionHoldReadArgs(p.scope.ExpectedRevision + 1)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	rows, err := w.Query(ctx, connectionDeletionHoldReadSQL, args...)
	record, err := readConnectionDeletionHold(ctx, rows, err)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if record.result.Revision <= p.scope.ExpectedRevision || record.result.CommandID != binding.CommandID {
		return kernel.RecoveryNotCommitted, nil
	}
	if !p.matchesHoldDecision(record, binding.CommandID) {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return kernel.RecoveryCommitted, nil
}
