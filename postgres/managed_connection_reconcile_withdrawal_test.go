package scimpostgres

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedReconcileWithdrawalOriginalRejectsSubstitutedTuple(t *testing.T) {
	parent, _ := identity.NewCommandID()
	child, _ := identity.NewCommandID()
	projection, _ := identity.NewCommandID()
	now := time.Now().UTC()
	x := managedReconcileWithdrawalInput{
		ParentID: parent, CommandID: child,
		ParentBinding:     identity.CommandBinding{CommandID: parent, TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", UserID: "AAAAAAAAAAAAAAAAAAAAAg", ActorID: "AAAAAAAAAAAAAAAAAAAAAg", ActorKind: authorization.SubjectUser, CorrelationID: string(parent), RecordID: "AAAAAAAAAAAAAAAAAAAAAw", PolicyID: "test-policy", PolicyVersion: 1},
		ParentFingerprint: sha256.Sum256([]byte("original-parent")),
		Scope:             scim.ConnectionScope{TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", OrganizationID: "AAAAAAAAAAAAAAAAAAAABA", ProviderID: "native-textual-provider", ProviderConnectionID: "AAAAAAAAAAAAAAAAAAAAAw"},
		ResourceID:        "AAAAAAAAAAAAAAAAAAAABg", UserID: "AAAAAAAAAAAAAAAAAAAABw", Generation: 2, ProjectionCommand: projection,
		ProjectionDigest: sha256.Sum256([]byte("inactive-original")), ContributionVersion: 1, MemberVersion: 1, MemberAuthority: 1,
		ConnectionVersion: 1, Mappings: []byte("original-mapping"), At: now,
	}
	x.Authority.ActorID = x.ParentBinding.UserID
	x.Authority.Scope = scim.Scope{TenantID: x.Scope.TenantID, OrganizationID: x.Scope.OrganizationID, ProviderID: string(x.Scope.ProviderID), ConnectionID: string(x.Scope.ProviderConnectionID)}
	x.Authority.ValidUntil = now.Add(time.Second)
	if err := x.validate(); err != nil {
		t.Fatal("valid distinct human/target original denied", err)
	}
	for _, test := range []struct {
		name   string
		change func(*managedReconcileWithdrawalInput)
	}{
		{"missing parent", func(x *managedReconcileWithdrawalInput) { x.ParentID = "" }},
		{"foreign child", func(x *managedReconcileWithdrawalInput) { x.CommandID = x.ParentID }},
		{"foreign tenant", func(x *managedReconcileWithdrawalInput) { x.Scope.TenantID = "AAAAAAAAAAAAAAAAAAAACA" }},
		{"foreign connection", func(x *managedReconcileWithdrawalInput) { x.Scope.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAACA" }},
		{"unsafe provider", func(x *managedReconcileWithdrawalInput) { x.Scope.ProviderID = "provider/foreign" }},
		{"missing fingerprint", func(x *managedReconcileWithdrawalInput) { x.ParentFingerprint = [32]byte{} }},
		{"missing incarnation", func(x *managedReconcileWithdrawalInput) { x.Generation = 0 }},
		{"missing source command", func(x *managedReconcileWithdrawalInput) { x.ProjectionCommand = "" }},
		{"missing contribution", func(x *managedReconcileWithdrawalInput) { x.ContributionVersion = 0 }},
		{"missing member", func(x *managedReconcileWithdrawalInput) { x.MemberVersion = 0 }},
		{"service actor substitution", func(x *managedReconcileWithdrawalInput) {
			x.ParentBinding.ActorKind = authorization.SubjectServiceAccount
		}},
		{"target replaces actor", func(x *managedReconcileWithdrawalInput) { x.ParentBinding.ActorID = identity.ActorID(x.UserID) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := x
			test.change(&changed)
			if changed.validate() == nil {
				t.Fatal("substituted or missing original custody admitted")
			}
		})
	}
}

func TestManagedReconcileWithdrawalCannotRunWithoutNativeWorkAdmission(t *testing.T) {
	p := &managedReconcileWithdrawalPhase{}
	if _, err := p.ApplyFeature(context.Background(), kernel.Work{}, identity.Command{}); err == nil {
		t.Fatal("missing native admission permitted membership effect")
	}
	if err := p.CheckFeatureCommit(context.Background(), kernel.Work{}, identity.Command{}); err == nil {
		t.Fatal("missing native admission permitted commit")
	}
	if _, err := p.RecoverParticipant(context.Background(), kernel.RecoveryWork{}); err == nil {
		t.Fatal("missing native recovery admitted effect")
	}
}
