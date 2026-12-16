package scimpostgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestDirectoryUserInventoryStartBindingProjectsCapturedEpochAndCutoffWithoutIO(t *testing.T) {
	owner, start := directoryUserStartCodec(t)
	want := DirectoryUserInventoryStartBinding{Epoch: start.source.epoch, ValidUntil: start.source.admission.ValidUntil}
	// This native codec fixture has no database or authority providers. Removing
	// its envelope provider also makes an attempted decrypt/recapture observable.
	owner.native.crypto = nil
	got, err := owner.DirectoryUserInventoryStartBinding(t.Context(), start)
	if err != nil || got != want {
		t.Fatal("project the exact captured initial epoch and original cutoff without IO", err)
	}
	// A later fixture represents a different native epoch and original clock
	// observation. Neither may replace metadata from the first opaque selector.
	timer := time.NewTimer(2 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	_, later := directoryUserStartCodec(t)
	later.source.epoch.Revision++
	if !later.source.admission.ReadStartedAt.After(start.source.admission.ReadStartedAt) {
		t.Fatal("later fixture did not advance its original clock observation")
	}
	laterBinding, err := owner.DirectoryUserInventoryStartBinding(t.Context(), later)
	if err != nil || laterBinding.Epoch != later.source.epoch || !laterBinding.ValidUntil.Equal(later.source.admission.ValidUntil) || laterBinding == want {
		t.Fatal("later selector did not retain its own distinct captured metadata", err)
	}
	again, err := owner.DirectoryUserInventoryStartBinding(t.Context(), start)
	if err != nil || again != want {
		t.Fatal("later epoch or clock observation replaced the initial selector's metadata", err)
	}
	got.Epoch.Revision++
	got.ValidUntil = got.ValidUntil.Add(time.Hour)
	if unchanged, err := owner.DirectoryUserInventoryStartBinding(t.Context(), start); err != nil || unchanged != want {
		t.Fatal("consumer edits changed the opaque selector or renewed its deadline", err)
	}
}

func TestDirectoryUserInventoryStartBindingPreservesSealedOriginalAfterOwnerRestart(t *testing.T) {
	owner, start := directoryUserStartCodec(t)
	retained, err := owner.SealDirectoryUserInventoryStart(t.Context(), start)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(retained) })
	restarted, _ := directoryUserInventoryCustodyCodec(t, owner.native.config().CredentialExpiresAt)
	opened, err := restarted.openDirectoryUserInventoryStart(t.Context(), retained)
	if err != nil {
		t.Fatal(err)
	}
	restarted.native.crypto = nil
	want := DirectoryUserInventoryStartBinding{Epoch: start.source.epoch, ValidUntil: start.source.admission.ValidUntil}
	got, err := restarted.DirectoryUserInventoryStartBinding(t.Context(), opened)
	if err != nil || got != want {
		t.Fatal("restored selector metadata changed epoch or renewed original cutoff", err)
	}
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		diagnostic := fmt.Sprintf(verb, got)
		if strings.Contains(diagnostic, string(want.Epoch.Scope.TenantID)) || strings.Contains(diagnostic, want.Epoch.Scope.ConnectionID) {
			t.Fatal("initial metadata diagnostic disclosed the private source scope")
		}
	}
	if wire, err := json.Marshal(got); err == nil || wire != nil {
		t.Fatal("initial metadata implicitly exported the private source epoch")
	}
}

func TestDirectoryUserInventoryStartBindingRejectsZeroWrongOwnerAndCancelledContext(t *testing.T) {
	owner, start := directoryUserStartCodec(t)
	foreign := *owner.native
	config := foreign.config()
	config.Scope.ConnectionID = "other-initial-metadata-source"
	foreign.config = func() Config { return config }
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, test := range []struct {
		name    string
		service *GroupsService
		start   DirectoryUserInventoryStart
		ctx     context.Context
	}{
		{"zero selector", owner, DirectoryUserInventoryStart{}, t.Context()},
		{"missing owner", nil, start, t.Context()},
		{"missing native owner", &GroupsService{}, start, t.Context()},
		{"foreign configured scope", &GroupsService{native: &foreign}, start, t.Context()},
		{"nil context", owner, start, nil},
		{"cancelled context", owner, start, cancelled},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := test.service.DirectoryUserInventoryStartBinding(test.ctx, test.start)
			var denied identity.ForbiddenError
			if !errors.As(err, &denied) || got != (DirectoryUserInventoryStartBinding{}) {
				t.Fatal("invalid initial metadata request did not return Forbidden with a zero projection", err)
			}
		})
	}
}

func TestDirectoryUserInventoryStartBindingHonorsOriginalExpiryWithoutRenewal(t *testing.T) {
	owner, start := directoryUserStartCodec(t)
	start.source.admission.ValidUntil = time.Now().UTC().Add(150 * time.Millisecond)
	start.source.admission.OrganizationValidUntil = start.source.admission.ValidUntil
	before, err := owner.DirectoryUserInventoryStartBinding(t.Context(), start)
	if err != nil || !before.ValidUntil.Equal(start.source.admission.ValidUntil) {
		t.Fatal("valid selector metadata changed its original cutoff", err)
	}
	timer := time.NewTimer(time.Until(start.source.admission.ValidUntil) + time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	got, err := owner.DirectoryUserInventoryStartBinding(t.Context(), start)
	var denied identity.ForbiddenError
	if !errors.As(err, &denied) || got != (DirectoryUserInventoryStartBinding{}) {
		t.Fatal("expired selector metadata renewed its original epoch/cutoff or exposed a nonzero result", err)
	}
}
