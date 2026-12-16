package scimpostgres

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestDirectorySourcePassEpochCommitmentBindsExactEpoch(t *testing.T) {
	_, observation := directorySourceTestObservation()
	bindings, err := observation.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	original := DirectorySourceEpoch{Scope: bindings.Scope, ConnectionVersion: bindings.ConnectionVersion, Revision: 7}
	field, err := DirectorySourcePassEpochField(original)
	if err != nil {
		t.Fatal(err)
	}
	if err := requireDirectorySourcePassEpochField([]identity.FeatureField{field}, original); err != nil {
		t.Fatal("original epoch commitment denied", err)
	}
	for _, change := range []func(*DirectorySourceEpoch){
		func(e *DirectorySourceEpoch) { e.Scope.TenantID = "other-tenant" },
		func(e *DirectorySourceEpoch) { e.Scope.OrganizationID = "other-organization" },
		func(e *DirectorySourceEpoch) { e.Scope.ProviderID = "other-provider" },
		func(e *DirectorySourceEpoch) { e.Scope.ConnectionID = "other-connection" },
		func(e *DirectorySourceEpoch) { e.ConnectionVersion++ },
		func(e *DirectorySourceEpoch) { e.Revision++ },
		func(e *DirectorySourceEpoch) { e.Revision = ^uint64(0) },
	} {
		changed := original
		change(&changed)
		other, err := DirectorySourcePassEpochField(changed)
		if err != nil || bytes.Equal(field.Value.Bytes, other.Value.Bytes) {
			t.Fatal("different source epoch shares original commitment", err)
		}
		if err := requireDirectorySourcePassEpochField([]identity.FeatureField{field}, changed); err == nil {
			t.Fatal("original commitment admitted a different source epoch")
		}
	}
	for _, fields := range [][]identity.FeatureField{
		nil, {field, field},
		{{Name: field.Name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "not-an-epoch"}}},
		{{Name: field.Name, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{1}}}},
	} {
		if err := requireDirectorySourcePassEpochField(fields, original); err == nil {
			t.Fatal("missing, duplicate or wrong epoch commitment admitted")
		}
	}
	for _, invalid := range []DirectorySourceEpoch{{}, {Scope: original.Scope, ConnectionVersion: 1}, {Scope: original.Scope, Revision: 1}} {
		if _, err := DirectorySourcePassEpochField(invalid); err == nil {
			t.Fatal("incomplete source epoch produced a commitment")
		}
	}
	oversized := original
	oversized.Scope.ConnectionID = strings.Repeat("a", 129)
	if _, err := DirectorySourcePassEpochField(oversized); err == nil {
		t.Fatal("oversized detached scope produced an epoch commitment")
	}
}

func TestDirectorySourcePassEpochRecordCommandRejectsUserFlowAndHumanActor(t *testing.T) {
	_, observation := directorySourceTestObservation()
	bindings, err := observation.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	source, err := observation.Field()
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := DirectorySourcePassEpochField(DirectorySourceEpoch{Scope: bindings.Scope, ConnectionVersion: bindings.ConnectionVersion, Revision: 7})
	if err != nil {
		t.Fatal(err)
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	operation := kernel.SSODirectorySyncSourcePassFinishRegistration().Operation
	spec := identity.FeatureCommandSpec{
		Operation: operation,
		Binding: identity.CommandBinding{CommandID: commandID, TenantID: bindings.Scope.TenantID, ActorID: bindings.ActorID,
			ActorKind: authorization.SubjectServiceAccount, OperationID: operation.OperationID,
			PolicyID: "directory-sync", PolicyVersion: 1, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion,
			RecordID: "source-pass-generation", CorrelationID: "source-pass-epoch-test"},
		Fields: []identity.FeatureField{source, epoch},
	}
	command, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal("original generation and service actor could not construct a record-scoped finish", err)
	}
	bound, ok := command.Feature()
	if !ok || bound.Binding.RecordID != spec.Binding.RecordID || bound.Binding.UserID != "" || bound.Binding.AnonymousFlowID != "" {
		t.Fatal("record-scoped finish acquired an authoring user or flow")
	}
	for _, test := range []struct {
		name   string
		change func(*identity.FeatureCommandSpec)
	}{
		{"creator user", func(s *identity.FeatureCommandSpec) { s.Binding.UserID = "creator-user" }},
		{"anonymous flow", func(s *identity.FeatureCommandSpec) { s.Binding.AnonymousFlowID = "anonymous-flow" }},
		{"human actor", func(s *identity.FeatureCommandSpec) { s.Binding.ActorKind = authorization.SubjectUser }},
		{"missing generation", func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := spec
			test.change(&changed)
			if _, err := identity.NewFeatureCommand(changed); err == nil {
				t.Fatal("record-scoped finish accepted a substituted subject or actor")
			}
		})
	}
}

func TestDirectorySourcePassEpochRejectsUnauthenticatedWork(t *testing.T) {
	groups, observation := directorySourceTestObservation()
	for _, fence := range []func(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command, DirectorySourceObservation, DirectorySourceEpoch) error{
		groups.RequireDirectorySourcePassEpoch, groups.RequireDirectorySourcePassEpochAtCommit,
	} {
		if err := fence(t.Context(), kernel.Work{}, nil, identity.Command{}, observation, DirectorySourceEpoch{}); err == nil {
			t.Fatal("epoch fence admitted unauthenticated Work")
		}
	}
}
