package scimpostgres

import (
	"crypto/sha256"
	"encoding/json"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// These tests cover the original attachment codec, not PostgreSQL admission,
// command commitment, or a successful membership withdrawal.
func TestManagedReconcileApplyCandidateRetainsExactOriginalBytes(t *testing.T) {
	x := managedReconcileWithdrawalInput{ResourceID: "selected-resource", Generation: 7,
		MemberVersion: 9, MemberAuthority: 11, ContributionVersion: 13,
		Mappings: []byte("original-mapping"), ProjectionDigest: sha256.Sum256([]byte("original-projection"))}
	wire, digest, err := managedReconcileApplyCandidate(x)
	if err != nil {
		t.Fatal(err)
	}
	var restored managedReconcileWithdrawalInput
	if err := json.Unmarshal(wire, &restored); err != nil {
		t.Fatal(err)
	}
	if restored.Generation != 7 || restored.ResourceID != x.ResourceID || restored.ContributionVersion != 13 {
		t.Fatal("original candidate changed during retention")
	}
	for _, change := range []func(*managedReconcileWithdrawalInput){
		func(x *managedReconcileWithdrawalInput) { x.Generation++ },
		func(x *managedReconcileWithdrawalInput) { x.ContributionVersion++ },
		func(x *managedReconcileWithdrawalInput) { x.MemberAuthority++ },
		func(x *managedReconcileWithdrawalInput) { x.ResourceID = "replacement-resource" },
		func(x *managedReconcileWithdrawalInput) { x.Scope.ProviderID = "replacement-provider" },
		func(x *managedReconcileWithdrawalInput) { x.Mappings = []byte("replacement-mapping") },
		func(x *managedReconcileWithdrawalInput) {
			x.ProjectionDigest = sha256.Sum256([]byte("replacement-projection"))
		},
	} {
		changed := x
		change(&changed)
		_, substituted, err := managedReconcileApplyCandidate(changed)
		if err != nil || substituted == digest {
			t.Fatal("changed target/source/version retained original commitment", err)
		}
	}
}

func TestManagedReconcileApplyCandidateRejectsCircularParentFingerprint(t *testing.T) {
	x := managedReconcileWithdrawalInput{ParentFingerprint: sha256.Sum256([]byte("not-an-original-field"))}
	if _, _, err := managedReconcileApplyCandidate(x); err == nil {
		t.Fatal("post-admission fingerprint entered pre-admission attachment")
	}
}

func TestManagedReconcileApplyOriginalCannotBecomeAnotherChild(t *testing.T) {
	parent, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	child, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	x := managedReconcileWithdrawalInput{ParentID: parent, CommandID: child}
	wire, digest, err := managedReconcileApplyCandidate(x)
	if err != nil {
		t.Fatal(err)
	}
	x.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if _, changed, err := managedReconcileApplyCandidate(x); err != nil || changed == digest {
		t.Fatal("new child retained original identity", err)
	}
	var original managedReconcileWithdrawalInput
	if err := json.Unmarshal(wire, &original); err != nil || original.CommandID != child {
		t.Fatal("retained child was refreshed", err)
	}
}
