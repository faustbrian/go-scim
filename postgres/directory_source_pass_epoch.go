package scimpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
)

// DirectorySourcePassEpochField commits the exact retained source epoch to an
// SSO source-pass command before reservation. It is not authority or a
// source observation. The command must also bind observation.Field(). Missing
// scope, connection version or revision denies. The detached commitment must
// not be logged or exposed in protocol responses.
func DirectorySourcePassEpochField(epoch DirectorySourceEpoch) (identity.FeatureField, error) {
	if epoch.ConnectionVersion == 0 || epoch.Revision == 0 {
		return identity.FeatureField{}, identity.ForbiddenError{}
	}
	for _, value := range []string{string(epoch.Scope.TenantID), string(epoch.Scope.OrganizationID), epoch.Scope.ProviderID, epoch.Scope.ConnectionID} {
		if !configuredID(value) {
			return identity.FeatureField{}, identity.ForbiddenError{}
		}
	}
	// Do not marshal DirectorySourceEpoch itself: its diagnostic boundary
	// deliberately forbids implicit serialization of the private source tuple.
	wire, err := json.Marshal(struct {
		Scope             scim.Scope
		ConnectionVersion uint64
		Revision          uint64
	}{epoch.Scope, epoch.ConnectionVersion, epoch.Revision})
	if err != nil {
		return identity.FeatureField{}, identity.UnavailableError{}
	}
	defer clear(wire)
	h := sha256.New()
	_, _ = h.Write([]byte("scim-postgres/directory-source-pass-epoch/v1\x00"))
	_, _ = h.Write(wire)
	return identity.FeatureField{Name: "scim.directory-source-pass-epoch", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: h.Sum(nil)}}, nil
}

// RequireDirectorySourcePassEpoch fences only the exact SSO source-pass finish
// owner's original synchronous Apply command. It borrows Work, locks the
// original directory/organization/authorization/connection owners, then compares
// the retained inventory epoch under the same connection lock that serializes
// native User/Group writers. It creates no transaction, permission, generation
// or storage. The SSO owner must authorize and complete its selected generation
// independently, propagate errors, and invoke the AtCommit fence as well.
func (s *GroupsService) RequireDirectorySourcePassEpoch(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, observation DirectorySourceObservation, epoch DirectorySourceEpoch) error {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	return s.requireDirectorySourcePassEpoch(ctx, w, owner, command, observation, epoch, directorySourcePassEpochRegistration())
}

// RequireDirectorySourcePassEpochAtCommit rechecks original command custody,
// source freshness and the same exact epoch during CheckFeatureCommit. It must
// not substitute for the Apply fence or reacquire/renew an observation. Missing,
// foreign, changed or expired evidence denies; absent optional epoch schema or
// storage failure is Unavailable. Install DirectorySourceEpochMigrationSource
// before using either fence. The source deadline and MaximumDuration bound IO.
func (s *GroupsService) RequireDirectorySourcePassEpochAtCommit(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, observation DirectorySourceObservation, epoch DirectorySourceEpoch) error {
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	return s.requireDirectorySourcePassEpoch(ctx, w, owner, command, observation, epoch, directorySourcePassEpochRegistration())
}

// RequireDirectorySourcePassAdvanceEpoch fences only the exact registered SSO
// nonterminal page-advance owner's original Apply Work and command. It reuses
// the original observation, epoch, authority and connection-lock checks without
// granting page completion or effects. Include both original commitments before
// reservation, propagate errors, and also invoke the corresponding AtCommit
// fence. The incumbent source-pass finish entry points remain finish-only.
func (s *GroupsService) RequireDirectorySourcePassAdvanceEpoch(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, observation DirectorySourceObservation, epoch DirectorySourceEpoch) error {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	return s.requireDirectorySourcePassEpoch(ctx, w, owner, command, observation, epoch, kernel.SSODirectorySyncSourcePassAdvanceRegistration())
}

// RequireDirectorySourcePassAdvanceEpochAtCommit rechecks the same original in
// the exact page-advance owner's terminal CheckFeatureCommit invocation after
// provisional effects. It cannot replace the Apply fence or renew custody.
// Like the finish fence, it borrows Work and never decrypts, acquires new source
// observations or opens a transaction. The original source deadline still binds.
func (s *GroupsService) RequireDirectorySourcePassAdvanceEpochAtCommit(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, observation DirectorySourceObservation, epoch DirectorySourceEpoch) error {
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	return s.requireDirectorySourcePassEpoch(ctx, w, owner, command, observation, epoch, kernel.SSODirectorySyncSourcePassAdvanceRegistration())
}

func (s *GroupsService) requireDirectorySourcePassEpoch(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, observation DirectorySourceObservation, epoch DirectorySourceEpoch, registration kernel.FeatureRegistration) error {
	bindings, err := s.directorySourceBinding(ctx, w, owner, command, observation, registration)
	if err != nil {
		return err
	}
	if epoch.Scope != bindings.Scope || epoch.ConnectionVersion != bindings.ConnectionVersion || epoch.Revision == 0 {
		return identity.ForbiddenError{}
	}
	spec, _ := command.Feature()
	if spec.Binding.UserID != "" || spec.Binding.AnonymousFlowID != "" || spec.Binding.RecordID == "" {
		return identity.ForbiddenError{}
	}
	if err := requireDirectorySourcePassEpochField(spec.Fields, epoch); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, s.native.config().MaximumDuration)
	defer cancel()
	ctx, finish := context.WithDeadline(ctx, bindings.ValidUntil)
	defer finish()
	if err := s.native.requireObservedDirectorySource(ctx, w, owner, observation, bindings); err != nil {
		return err
	}
	// requireObservedDirectorySource holds nativePhase.requireConnection's
	// FOR UPDATE until this Work ends. Native projection triggers advance this
	// same row, so no writer can change the epoch between comparison and commit.
	rows, err := w.Query(ctx, directorySourcePassEpochReadSQL, scopeArgs(bindings.Scope)...)
	if err != nil {
		return identity.UnavailableError{}
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return identity.UnavailableError{}
		}
		return identity.ForbiddenError{}
	}
	var revision string
	if rows.Scan(&revision) != nil || rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	value, err := strconv.ParseUint(revision, 10, 64)
	if err != nil || value == 0 {
		return identity.UnavailableError{}
	}
	if value != epoch.Revision {
		return identity.ForbiddenError{}
	}
	if !liveConnection(ctx, observation.admission.connection) {
		return identity.ForbiddenError{}
	}
	return nil
}

const directorySourcePassEpochReadSQL = `SELECT inventory_epoch::text FROM scim.connections
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`

func directorySourcePassEpochRegistration() kernel.FeatureRegistration {
	return kernel.SSODirectorySyncSourcePassFinishRegistration()
}

func requireDirectorySourcePassEpochField(fields []identity.FeatureField, epoch DirectorySourceEpoch) error {
	expected, err := DirectorySourcePassEpochField(epoch)
	if err != nil {
		return err
	}
	matches := 0
	for _, field := range fields {
		if field.Name != expected.Name {
			continue
		}
		if field.Value.Kind != identity.FeatureBytes || !bytes.Equal(field.Value.Bytes, expected.Value.Bytes) {
			return identity.ForbiddenError{}
		}
		matches++
	}
	if matches != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}
