package scimpostgres

import (
	"context"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestRestoreDirectorySourcePassChildObservationPreservesOriginal(t *testing.T) {
	for _, kind := range []DirectorySourcePassCursorKind{DirectorySourcePassUserCursor, DirectorySourcePassGroupCursor, DirectorySourcePassUserTerminal} {
		owner, cursor, wire := advanceCustodyOriginal(t, kind, time.Time{})
		t.Cleanup(func() { clear(wire) })
		custody, err := owner.PrepareDirectorySourcePassAdvanceCustody(t.Context(), kind, wire)
		if err != nil {
			t.Fatal(err)
		}
		original := custody.observation
		wantBindings, err := original.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		wantField, err := original.Field()
		if err != nil {
			t.Fatal(err)
		}
		got, err := owner.RestoreDirectorySourcePassChildObservation(t.Context(), custody, cursor.epoch)
		if err != nil {
			t.Fatal("restore selected original for the real child Work", err)
		}
		if !reflect.DeepEqual(got, original) {
			t.Fatal("child restoration replaced the original observation or authority")
		}
		bindings, err := got.Bindings()
		if err != nil || bindings != wantBindings {
			t.Fatal("child restoration changed original scope, connection or freshness", err)
		}
		field, err := got.Field()
		if err != nil || !reflect.DeepEqual(field, wantField) {
			t.Fatal("child restoration changed the original command commitment", err)
		}
		for _, fence := range []func(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command, DirectorySourceObservation) error{
			owner.RequireDirectorySource, owner.RequireDirectorySourceAtCommit,
		} {
			if err := fence(t.Context(), kernel.Work{}, nil, identity.Command{}, got); err == nil {
				t.Fatal("restoring an original observation bypassed registered child Work authorization")
			}
		}
	}
}

func TestRestoreDirectorySourcePassChildObservationRejectsWrongSelectedBinding(t *testing.T) {
	owner, cursor, wire := advanceCustodyOriginal(t, DirectorySourcePassUserCursor, time.Time{})
	t.Cleanup(func() { clear(wire) })
	custody, err := owner.PrepareDirectorySourcePassAdvanceCustody(t.Context(), DirectorySourcePassUserCursor, wire)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*DirectorySourceEpoch)
	}{
		{"zero", func(e *DirectorySourceEpoch) { *e = DirectorySourceEpoch{} }},
		{"tenant", func(e *DirectorySourceEpoch) { e.Scope.TenantID = "other" }},
		{"organization", func(e *DirectorySourceEpoch) { e.Scope.OrganizationID = "other" }},
		{"provider", func(e *DirectorySourceEpoch) { e.Scope.ProviderID = "other" }},
		{"connection", func(e *DirectorySourceEpoch) { e.Scope.ConnectionID = "other" }},
		{"connection version", func(e *DirectorySourceEpoch) { e.ConnectionVersion++ }},
		{"epoch", func(e *DirectorySourceEpoch) { e.Revision++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expected := cursor.epoch
			tc.change(&expected)
			got, err := owner.RestoreDirectorySourcePassChildObservation(t.Context(), custody, expected)
			if err == nil || !reflect.DeepEqual(got, DirectorySourceObservation{}) {
				t.Fatal("child restoration accepted a different selected source binding")
			}
		})
	}
}

func TestRestoreDirectorySourcePassChildObservationRejectsMalformedCustodyAndOwner(t *testing.T) {
	owner, cursor, wire := advanceCustodyOriginal(t, DirectorySourcePassUserCursor, time.Time{})
	t.Cleanup(func() { clear(wire) })
	custody, err := owner.PrepareDirectorySourcePassAdvanceCustody(t.Context(), DirectorySourcePassUserCursor, wire)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*DirectorySourcePassAdvanceCustody)
	}{
		{"zero", func(c *DirectorySourcePassAdvanceCustody) { *c = DirectorySourcePassAdvanceCustody{} }},
		{"absent original", func(c *DirectorySourcePassAdvanceCustody) { c.observation = DirectorySourceObservation{} }},
		{"absent epoch", func(c *DirectorySourcePassAdvanceCustody) { c.epoch = DirectorySourceEpoch{} }},
		{"absent epoch revision", func(c *DirectorySourcePassAdvanceCustody) { c.epoch.Revision = 0 }},
		{"epoch scope disagrees with original", func(c *DirectorySourcePassAdvanceCustody) { c.epoch.Scope.ConnectionID = "other" }},
		{"epoch version disagrees with original", func(c *DirectorySourcePassAdvanceCustody) { c.epoch.ConnectionVersion++ }},
		{"malformed original authority", func(c *DirectorySourcePassAdvanceCustody) { c.observation.admission.directory.GlobalVersion = 0 }},
		{"extended original deadline", func(c *DirectorySourcePassAdvanceCustody) {
			c.observation.admission.connection.AuthorityValidUntil = c.observation.admission.connection.AuthorityReadBeganAt.Add(time.Hour)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalid := custody
			tc.change(&invalid)
			// Even agreeing with the malformed custody's epoch cannot replace
			// validation against the original native observation.
			got, err := owner.RestoreDirectorySourcePassChildObservation(t.Context(), invalid, invalid.epoch)
			if err == nil || !reflect.DeepEqual(got, DirectorySourceObservation{}) {
				t.Fatal("malformed custody supplied a child observation")
			}
		})
	}
	foreign := *owner.native
	var missing *GroupsService
	for _, service := range []*GroupsService{missing, {}, {native: &foreign}} {
		got, err := service.RestoreDirectorySourcePassChildObservation(t.Context(), custody, cursor.epoch)
		if err == nil || !reflect.DeepEqual(got, DirectorySourceObservation{}) {
			t.Fatal("missing or separately configured native owner restored another owner's observation")
		}
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, ctx := range []context.Context{nil, cancelled} {
		got, err := owner.RestoreDirectorySourcePassChildObservation(ctx, custody, cursor.epoch)
		if err == nil || !reflect.DeepEqual(got, DirectorySourceObservation{}) {
			t.Fatal("unusable caller context restored child observation")
		}
	}
}

func TestRestoreDirectorySourcePassChildObservationRetainsOriginalDeadline(t *testing.T) {
	owner, cursor := directoryUserInventoryCustodyCodec(t, time.Time{})
	cursor.admission.ValidUntil = time.Now().UTC().Add(150 * time.Millisecond)
	cursor.admission.OrganizationValidUntil = cursor.admission.ValidUntil
	wire, err := owner.sealDirectorySourcePassCursor(t.Context(), DirectorySourcePassUserCursor, cursor)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	custody, err := owner.PrepareDirectorySourcePassAdvanceCustody(t.Context(), DirectorySourcePassUserCursor, wire)
	if err != nil {
		t.Fatal(err)
	}
	original, err := owner.RestoreDirectorySourcePassChildObservation(t.Context(), custody, cursor.epoch)
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := original.Bindings()
	if err != nil || !bindings.ValidUntil.Equal(cursor.admission.ValidUntil) || !bindings.ReadStartedAt.Equal(cursor.admission.ReadStartedAt) {
		t.Fatal("restoration refreshed the original cutoff", err)
	}
	timer := time.NewTimer(time.Until(cursor.admission.ValidUntil) + time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	if _, err := original.Bindings(); err == nil {
		t.Fatal("restored child observation outlived its original custody")
	}
	if got, err := owner.RestoreDirectorySourcePassChildObservation(t.Context(), custody, cursor.epoch); err == nil || !reflect.DeepEqual(got, DirectorySourceObservation{}) {
		t.Fatal("repeated restoration renewed expired original authority")
	}
}
