package scimpostgres

import (
	"bytes"
	"context"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestDirectorySourcePassUserStartAdvanceCustodyRestoresOriginalBeforeHeldPageRecovery(t *testing.T) {
	owner, start := directoryUserStartCodec(t)
	retained, err := owner.SealDirectoryUserInventoryStart(t.Context(), start)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(retained) })
	unchanged := bytes.Clone(retained)
	t.Cleanup(func() { clear(unchanged) })
	original, err := start.restore(owner.native)
	if err != nil {
		t.Fatal(err)
	}
	wantBindings, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	wantSource, err := original.Field()
	if err != nil {
		t.Fatal(err)
	}
	wantEpoch, err := DirectorySourcePassEpochField(start.source.epoch)
	if err != nil {
		t.Fatal(err)
	}
	restarted, _ := directoryUserInventoryCustodyCodec(t, owner.native.config().CredentialExpiresAt)
	// SSO must obtain this original from its stored before-frontier before it
	// can authenticate its held proposal. No selected successor is needed here.
	custody, err := restarted.PrepareDirectorySourcePassAdvanceCustody(t.Context(), DirectorySourcePassUserStart, retained)
	if err != nil {
		t.Fatal("prepare Advance custody from the exact retained initial selector", err)
	}
	fields, err := custody.Fields()
	if err != nil || !reflect.DeepEqual(fields, []identity.FeatureField{wantSource, wantEpoch}) || custody.epoch != start.source.epoch {
		t.Fatal("initial Advance preparation changed source scope, epoch or original command commitments", err)
	}
	restored, err := restarted.RestoreDirectorySourcePassChildObservation(t.Context(), custody, start.source.epoch)
	if err != nil {
		t.Fatal("restore the original child observation before held-page recovery", err)
	}
	bindings, err := restored.Bindings()
	if err != nil || bindings != wantBindings {
		t.Fatal("initial Advance restoration changed original scope, read start or cutoff", err)
	}
	field, err := restored.Field()
	if err != nil || !reflect.DeepEqual(field, wantSource) || !bytes.Equal(retained, unchanged) {
		t.Fatal("initial Advance restoration replaced original authority or rewrote the stored selector", err)
	}
	fields[0].Value.Bytes[0] ^= 1
	again, err := custody.Fields()
	if err != nil || !reflect.DeepEqual(again, []identity.FeatureField{wantSource, wantEpoch}) {
		t.Fatal("consumer-owned command fields mutated prepared initial custody", err)
	}
}

func TestDirectorySourcePassUserStartAdvanceCustodyKeepsEveryNativePurposeSeparate(t *testing.T) {
	owner, start := directoryUserStartCodec(t)
	retained, err := owner.SealDirectoryUserInventoryStart(t.Context(), start)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(retained) })
	for _, kind := range []DirectorySourcePassCursorKind{0, DirectorySourcePassUserCursor, DirectorySourcePassGroupCursor, DirectorySourcePassUserTerminal, 255} {
		if got, err := owner.PrepareDirectorySourcePassAdvanceCustody(t.Context(), kind, retained); err == nil || !reflect.DeepEqual(got, DirectorySourcePassAdvanceCustody{}) {
			t.Fatal("initial selector became another native Advance purpose")
		}
	}
	for _, kind := range []DirectorySourcePassCursorKind{DirectorySourcePassUserCursor, DirectorySourcePassGroupCursor, DirectorySourcePassUserTerminal} {
		otherOwner, _, other := advanceCustodyOriginal(t, kind, time.Time{})
		t.Cleanup(func() { clear(other) })
		if got, err := otherOwner.PrepareDirectorySourcePassAdvanceCustody(t.Context(), DirectorySourcePassUserStart, other); err == nil || !reflect.DeepEqual(got, DirectorySourcePassAdvanceCustody{}) {
			t.Fatal("ordinary or terminal native wire became initial Advance custody")
		}
	}
	// Initial selection may prepare Advance, but it does not select the existing
	// committed-child successor-recovery path's ordinary/terminal dispatch.
	if got, err := owner.openDirectorySourcePassCursor(t.Context(), DirectorySourcePassUserStart, retained); err == nil || got != (DirectoryUserInventoryPageCursor{}) {
		t.Fatal("initial selection widened committed-child cursor recovery")
	}
	if got, err := owner.sealDirectorySourcePassCursor(t.Context(), DirectorySourcePassUserStart, start.source); err == nil || got != nil {
		t.Fatal("committed-child cursor recovery can rewrap an initial selector")
	}
}

func TestDirectorySourcePassUserStartAdvanceCustodyRejectsForeignScopeAndSelectedEpoch(t *testing.T) {
	owner, start := directoryUserStartCodec(t)
	retained, err := owner.SealDirectoryUserInventoryStart(t.Context(), start)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(retained) })
	custody, err := owner.PrepareDirectorySourcePassAdvanceCustody(t.Context(), DirectorySourcePassUserStart, retained)
	if err != nil {
		t.Fatal(err)
	}
	foreign := *owner.native
	config := foreign.config()
	config.Scope.ConnectionID = "other-initial-connection"
	foreign.config = func() Config { return config }
	if got, err := (&GroupsService{native: &foreign}).PrepareDirectorySourcePassAdvanceCustody(t.Context(), DirectorySourcePassUserStart, retained); err == nil || !reflect.DeepEqual(got, DirectorySourcePassAdvanceCustody{}) {
		t.Fatal("foreign configured connection restored initial Advance custody")
	}
	wrong := start.source.epoch
	wrong.Revision++
	if got, err := owner.RestoreDirectorySourcePassChildObservation(t.Context(), custody, wrong); err == nil || !reflect.DeepEqual(got, DirectorySourceObservation{}) {
		t.Fatal("initial child observation accepted a different selected epoch")
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, ctx := range []context.Context{nil, cancelled} {
		if got, err := owner.PrepareDirectorySourcePassAdvanceCustody(ctx, DirectorySourcePassUserStart, retained); err == nil || !reflect.DeepEqual(got, DirectorySourcePassAdvanceCustody{}) {
			t.Fatal("unusable caller context restored initial Advance custody")
		}
	}
}

func TestDirectorySourcePassUserStartAdvanceCustodyCannotRenewOriginalCutoff(t *testing.T) {
	owner, start := directoryUserStartCodec(t)
	start.source.admission.ValidUntil = time.Now().UTC().Add(150 * time.Millisecond)
	start.source.admission.OrganizationValidUntil = start.source.admission.ValidUntil
	retained, err := owner.SealDirectoryUserInventoryStart(t.Context(), start)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(retained) })
	custody, err := owner.PrepareDirectorySourcePassAdvanceCustody(t.Context(), DirectorySourcePassUserStart, retained)
	if err != nil {
		t.Fatal(err)
	}
	original, err := owner.RestoreDirectorySourcePassChildObservation(t.Context(), custody, start.source.epoch)
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := original.Bindings()
	if err != nil || !bindings.ValidUntil.Equal(start.source.admission.ValidUntil) || !bindings.ReadStartedAt.Equal(start.source.admission.ReadStartedAt) {
		t.Fatal("initial Advance preparation changed the original cutoff", err)
	}
	timer := time.NewTimer(time.Until(start.source.admission.ValidUntil) + time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	if fields, err := custody.Fields(); err == nil || fields != nil {
		t.Fatal("prepared initial Advance custody outlived its original cutoff")
	}
	if got, err := owner.RestoreDirectorySourcePassChildObservation(t.Context(), custody, start.source.epoch); err == nil || !reflect.DeepEqual(got, DirectorySourceObservation{}) {
		t.Fatal("repeated initial child restoration renewed original authority")
	}
	if got, err := owner.PrepareDirectorySourcePassAdvanceCustody(t.Context(), DirectorySourcePassUserStart, retained); err == nil || !reflect.DeepEqual(got, DirectorySourcePassAdvanceCustody{}) {
		t.Fatal("repreparing the retained initial selector renewed original authority")
	}
}
