package scimpostgres

import (
	"bytes"
	"encoding/json"
	"testing"

	scim "github.com/faustbrian/go-scim"
)

func TestManagedReconcileApplyCandidateRetainsOriginalContinuation(t *testing.T) {
	boundary := managedConnectionCursorTestID(4)
	var original managedReconcileWithdrawalInput
	if err := json.Unmarshal([]byte(`{"ResourceID":"`+boundary+`","NextAfter":"`+boundary+`"}`), &original); err != nil {
		t.Fatal(err)
	}
	wire, _, err := managedReconcileApplyCandidate(original)
	if err != nil || !bytes.Contains(wire, []byte(`"NextAfter":"`+boundary+`"`)) {
		t.Fatal("original preparation did not retain the selected page continuation", err)
	}
	original.NextAfter = ""
	legacy, _, err := managedReconcileApplyCandidate(original)
	if err != nil || bytes.Contains(legacy, []byte(`"NextAfter"`)) {
		t.Fatal("absent continuation changed legacy original candidate bytes", err)
	}
}

func TestManagedReconcileApplyCursorContinuesOnlyExactUserProfile(t *testing.T) {
	f := newManagedReconcileCursorFixture()
	f.selector.Mode, f.selector.Limit = scim.ConnectionReconcileApply, 1
	position := managedReconcilePosition{resourceType: "User", after: managedConnectionCursorTestID(4)}
	raw := f.encode(position)
	if raw == "" {
		t.Fatal("committed User page cannot select its next bounded User page")
	}
	if got, ok := f.decode(raw); !ok || got != position {
		t.Fatal("Apply continuation changed its exact User boundary")
	}
	for _, change := range []func(*managedReconcileCursorFixture){
		func(f *managedReconcileCursorFixture) { f.selector.Mode = scim.ConnectionReconcileDryRun },
		func(f *managedReconcileCursorFixture) { f.selector.ExpectedVersion++ },
		func(f *managedReconcileCursorFixture) { f.scope.ProviderID = "other-provider" },
		func(f *managedReconcileCursorFixture) { f.selector.Limit = 2 },
	} {
		changed := f
		change(&changed)
		if _, ok := changed.decode(raw); ok {
			t.Fatal("Apply continuation escaped its exact original profile")
		}
	}
	if f.encode(managedReconcilePosition{resourceType: "Group"}) != "" {
		t.Fatal("User withdrawal continuation expanded into Group authority")
	}
	dry := f
	dry.selector.Mode = scim.ConnectionReconcileDryRun
	if _, ok := f.decode(dry.encode(position)); ok {
		t.Fatal("dry-run cursor became Apply authority")
	}
}
