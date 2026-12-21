package scimpostgres

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
)

func groupRepairPolicyFixture(t *testing.T) *managedReconcileGroupRepairPolicy {
	t.Helper()
	mapping, previous := groupApplyPolicyFixture(t)
	previous.Batch.Deltas[0], _ = sso.NewDirectoryGroupMembershipDelta(identity.CommandID(managedConnectionCursorTestID(7)), mapping.Groups[0].GroupID, mapping.Members[0].MemberID, sso.DirectoryMembershipAdd)
	policy, err := newManagedReconcileGroupRepairPolicy(mapping, ManagedConnectionGroupRepairConfig{
		GenerationID: previous.GenerationID, Batch: previous.Batch, Contributor: previous.Contributor})
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func TestManagedReconcileGroupRepairSourceRequiresExactPresentActiveMembership(t *testing.T) {
	p := groupRepairPolicyFixture(t)
	for _, test := range []struct {
		name, user, member                         string
		active, userDeleted, groupDeleted, allowed bool
	}{
		{"present active mapped member", string(p.original.User), p.original.Member, true, false, false, true},
		{"absent edge", string(p.original.User), "", true, false, false, false},
		{"foreign edge", string(p.original.User), managedConnectionCursorTestID(9), true, false, false, false},
		{"inactive User", string(p.original.User), p.original.Member, false, false, false, false},
		{"deleted User", string(p.original.User), p.original.Member, true, true, false, false},
		{"deleted Group", string(p.original.User), p.original.Member, true, false, true, false},
		{"rebound User", managedConnectionCursorTestID(9), p.original.Member, true, false, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
			members := []any{}
			if test.member != "" {
				members = append(members, map[string]any{"value": test.member, "type": "User", "$ref": "https://example.test/scim/Users/" + test.member})
			}
			group, _ := json.Marshal(scim.Resource{ID: p.original.Group, Schemas: []string{"urn:ietf:params:scim:schemas:core:2.0:Group"}, Version: "group-original", CreatedAt: now, LastModified: now, Attributes: map[string]any{"members": members}})
			user, _ := json.Marshal(scim.Resource{ID: p.original.Member, Schemas: []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, Version: "user-original", CreatedAt: now, LastModified: now, Attributes: map[string]any{"active": test.active}})
			original, err := managedReconcileGroupRepairSource(p.original, "https://example.test/scim", group, test.groupDeleted, user, test.userDeleted, test.user)
			if test.allowed {
				if err != nil || original.Batch != p.original || original.GroupDigest == ([32]byte{}) || original.UserDigest == ([32]byte{}) {
					t.Fatal("genuine source membership lost original custody", err)
				}
			} else if err == nil || original != (managedReconcileGroupRepairInput{}) {
				t.Fatal("absent or foreign membership became add authority")
			}
		})
	}
}

func TestManagedReconcileGroupRepairRetainsAddWithoutReinterpretingWithdrawal(t *testing.T) {
	p := groupRepairPolicyFixture(t)
	batch, err := managedReconcileGroupRepairBatch(p.original)
	if err != nil {
		t.Fatal(err)
	}
	edge, err := batch.Deltas[0].GroupMembership()
	if err != nil || edge.Action != sso.DirectoryMembershipAdd {
		t.Fatal("original add was reconstructed as withdrawal", err)
	}
	_, withdrawal := groupApplyPolicyFixture(t)
	mapping, _ := groupApplyPolicyFixture(t)
	if selected, err := newManagedReconcileGroupRepairPolicy(mapping, ManagedConnectionGroupRepairConfig{GenerationID: withdrawal.GenerationID, Batch: withdrawal.Batch, Contributor: withdrawal.Contributor}); err == nil || selected != nil {
		t.Fatal("withdrawal was admitted as repair")
	}
	legacy, err := newManagedReconcileGroupApplyPolicy(mapping, withdrawal)
	if err != nil || legacy.configuration("native") == p.configuration("native") {
		t.Fatal("add and withdrawal share keyed intent", err)
	}
}

func TestManagedReconcileGroupRepairOriginalHasDistinctSchemaAndUnchangedLegacyOmission(t *testing.T) {
	policy := groupRepairPolicyFixture(t)
	p := &managedReconcileApplyPhase{groupRepair: policy, writer: &managedConnectionWriter{config: ManagedConnectionWriteConfig{Provisioning: Config{ConfigurationID: "native"}}}}
	original := managedReconcileGroupRepairInput{ParentID: identity.CommandID(managedConnectionCursorTestID(9)), Batch: policy.original, GroupDigest: [32]byte{1}, UserDigest: [32]byte{2}}
	x := managedReconcileApplyInput{CommandID: original.ParentID, Scope: original.Batch.Scope,
		Selector:      scim.ConnectionReconcileRequest{Mode: scim.ConnectionReconcileApply, Limit: 1},
		Configuration: p.configuration(), GroupRepair: &original}
	if err := p.validateOriginalChild(x); err != nil {
		t.Fatal("original mapped repair attachment was rejected", err)
	}
	op := kernel.SCIMManagedReconcileGroupAddRegistration().Operation
	binding := identity.CommandBinding{CommandID: x.CommandID, TenantID: x.Scope.TenantID, UserID: "administrator", ActorID: "administrator", ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: "policy", PolicyVersion: 1, CorrelationID: string(x.CommandID), RecordID: string(x.Scope.ProviderConnectionID)}
	command, err := managedReconcileApplyOriginalCommand(binding, x)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := command.Feature()
	if spec.Operation != op || p.registration().Operation != op || p.FeatureOperations()[0] != op {
		t.Fatal("selected add was admitted under the withdrawal schema")
	}
	legacyWire, err := json.Marshal(managedReconcileApplyInput{})
	if err != nil || bytes.Contains(legacyWire, []byte(`"GroupRepair"`)) {
		t.Fatal("unselected repair changed legacy canonical input", err)
	}
	for _, edit := range []func(*managedReconcileApplyInput){
		func(x *managedReconcileApplyInput) { x.Group = &managedReconcileGroupApplyInput{} },
		func(x *managedReconcileApplyInput) { x.Child.CommandID = x.CommandID },
		func(x *managedReconcileApplyInput) { x.GroupRepair.Batch.Predecessor[0] ^= 1 },
		func(x *managedReconcileApplyInput) { x.GroupRepair.ParentID = policy.original.CommandID },
		func(x *managedReconcileApplyInput) { x.GroupRepair.UserDigest = [32]byte{} },
		func(x *managedReconcileApplyInput) { x.Selector.Cursor = "other-cursor" },
		func(x *managedReconcileApplyInput) { x.Selector.Limit = 2 },
	} {
		changed, attachment := x, *x.GroupRepair
		changed.GroupRepair = &attachment
		edit(&changed)
		if p.validateOriginalChild(changed) == nil {
			t.Fatal("another child, source or cursor reinterpreted the original add")
		}
	}
	result := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "native-preparation-audit",
		Feature: &identity.FeatureReceipt{Operation: op, BeforeVersion: 3, AfterVersion: 3}}
	if err := validateManagedReconcileApplyTerminal(binding, 3, result); err != nil {
		t.Fatal("original Group-add preparation shape was rejected", err)
	}
	result.Feature.Operation = managedReconcileApplyRegistration().Operation
	if validateManagedReconcileApplyTerminal(binding, 3, result) == nil {
		t.Fatal("withdrawal receipt shape became Group-add preparation")
	}
}
