package scimpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	"github.com/faustbrian/go-sso"
)

type groupApplyTestContributor struct{}

func (*groupApplyTestContributor) ApplyDirectoryDelta(context.Context, sso.DirectoryDeltaBatch) (sso.DirectoryApplyResult, error) {
	return sso.DirectoryApplyResult{}, nil
}

func TestManagedReconcileGroupContributorKindsPreserveSelection(t *testing.T) {
	for _, test := range []struct {
		name        string
		contributor sso.DirectorySyncContributor
		allowed     bool
	}{
		{"nil interface", nil, false},
		{"typed nil pointer", (*groupApplyTestContributor)(nil), false},
		{"native pointer", &groupApplyTestContributor{}, true},
		{"value contributor", struct{ *groupApplyTestContributor }{&groupApplyTestContributor{}}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			mapping, config := groupApplyPolicyFixture(t)
			config.Contributor = test.contributor
			withdrawal, err := newManagedReconcileGroupApplyPolicy(mapping, config)
			if test.allowed {
				if err != nil || withdrawal == nil {
					t.Fatal("withdrawal rejected supported contributor", err)
				}
			} else if err == nil || withdrawal != nil {
				t.Fatal("withdrawal changed contributor admission", err)
			}
			repair := ManagedConnectionGroupRepairConfig(config)
			repair.Batch.Deltas[0], err = sso.NewDirectoryGroupMembershipDelta(identity.CommandID(managedConnectionCursorTestID(7)), mapping.Groups[0].GroupID, mapping.Members[0].MemberID, sso.DirectoryMembershipAdd)
			if err != nil {
				t.Fatal(err)
			}
			selected, err := newManagedReconcileGroupRepairPolicy(mapping, repair)
			if test.allowed {
				if err != nil || selected == nil {
					t.Fatal("repair rejected supported contributor", err)
				}
			} else if err == nil || selected != nil {
				t.Fatal("repair changed contributor admission", err)
			}
		})
	}
}

func TestManagedReconcileGroupApplySourceRequiresActiveExactUser(t *testing.T) {
	mapping, config := groupApplyPolicyFixture(t)
	policy, err := newManagedReconcileGroupApplyPolicy(mapping, config)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, user                                 string
		active, userDeleted, groupDeleted, allowed bool
	}{
		{"empty Group/active User", string(policy.original.User), true, false, false, true},
		{"tombstoned Group/active User", string(policy.original.User), true, false, true, true},
		{"empty Group/inactive User", string(policy.original.User), false, false, false, false},
		{"empty Group/deleted User", string(policy.original.User), true, true, false, false},
		{"rebound User", managedConnectionCursorTestID(10), true, false, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
			group, err := json.Marshal(scim.Resource{ID: policy.original.Group, Schemas: []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
				Version: "group-original", CreatedAt: now, LastModified: now, Attributes: map[string]any{"members": []any{}}})
			if err != nil {
				t.Fatal(err)
			}
			if test.groupDeleted {
				group = []byte("null")
			}
			user, err := json.Marshal(scim.Resource{ID: policy.original.Member, Schemas: []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
				Version: "user-original", CreatedAt: now, LastModified: now, Attributes: map[string]any{"active": test.active}})
			if err != nil {
				t.Fatal(err)
			}
			original, err := managedReconcileGroupWithdrawalSource(policy.original, "https://example.test/scim", group, test.groupDeleted, user, test.userDeleted, test.user)
			if test.allowed {
				if err != nil || original.Batch != policy.original || original.GroupDigest == ([32]byte{}) || original.UserDigest == ([32]byte{}) {
					t.Fatal("genuine source withdrawal lost its exact original candidate", err)
				}
			} else if err == nil || original != (managedReconcileGroupApplyInput{}) {
				t.Fatal("inactive or rebound User became Group withdrawal evidence")
			}
		})
	}
}

func TestManagedReconcileGroupApplyOmissionPreservesUserInput(t *testing.T) {
	wire, err := json.Marshal(managedReconcileApplyInput{})
	if err != nil || bytes.Contains(wire, []byte(`"Group"`)) {
		t.Fatal("unselected Group profile changed legacy canonical input", err)
	}
}

func groupApplyPolicyFixture(t *testing.T) (scimorganization.DirectoryMappingConfig, ManagedConnectionGroupWithdrawalConfig) {
	t.Helper()
	mapping := scimorganization.DirectoryMappingConfig{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ConnectionID: "connection", MappingVersion: 7,
		Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: managedConnectionCursorTestID(4), TeamID: "team"}},
		Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: managedConnectionCursorTestID(5), UserID: identity.UserID(managedConnectionCursorTestID(6))}}}
	delta, err := sso.NewDirectoryGroupMembershipDelta(identity.CommandID(managedConnectionCursorTestID(7)), mapping.Groups[0].GroupID, mapping.Members[0].MemberID, sso.DirectoryMembershipRemove)
	if err != nil {
		t.Fatal(err)
	}
	return mapping, ManagedConnectionGroupWithdrawalConfig{GenerationID: identity.CommandID(managedConnectionCursorTestID(8)),
		Batch: sso.DirectoryDeltaBatch{TenantID: mapping.TenantID, OrganizationID: mapping.OrganizationID, ProviderID: mapping.ProviderID,
			ConnectionID: mapping.ConnectionID, MappingVersion: mapping.MappingVersion, Generation: 3, PredecessorCheckpoint: [32]byte{1}, Deltas: []sso.DirectoryDelta{delta}},
		Contributor: &groupApplyTestContributor{}}
}

func TestManagedReconcileGroupApplyRetainsOnlyExactOriginalWithdrawal(t *testing.T) {
	mapping, config := groupApplyPolicyFixture(t)
	policy, err := newManagedReconcileGroupApplyPolicy(mapping, config)
	if err != nil {
		t.Fatal("exact admitted one-Group withdrawal could not select the owner port", err)
	}
	original := policy.configuration("native-profile")
	config.Batch.Deltas[0], err = sso.NewDirectoryGroupMembershipDelta(identity.CommandID(managedConnectionCursorTestID(9)), mapping.Groups[0].GroupID, mapping.Members[0].MemberID, sso.DirectoryMembershipRemove)
	if err != nil {
		t.Fatal(err)
	}
	if policy.configuration("native-profile") != original {
		t.Fatal("caller batch mutation changed the retained original")
	}
	changed, err := newManagedReconcileGroupApplyPolicy(mapping, config)
	if err != nil || changed.configuration("native-profile") == original {
		t.Fatal("another child reused the original keyed configuration", err)
	}
	for _, edit := range []func(*ManagedConnectionGroupWithdrawalConfig){
		func(c *ManagedConnectionGroupWithdrawalConfig) { c.Batch.MappingVersion++ },
		func(c *ManagedConnectionGroupWithdrawalConfig) { c.Batch.ConnectionID = "other" },
		func(c *ManagedConnectionGroupWithdrawalConfig) { c.GenerationID = "" },
		func(c *ManagedConnectionGroupWithdrawalConfig) { c.Contributor = (*groupApplyTestContributor)(nil) },
		func(c *ManagedConnectionGroupWithdrawalConfig) {
			c.Batch.Deltas[0], _ = sso.NewDirectoryGroupMembershipDelta(identity.CommandID(managedConnectionCursorTestID(7)), mapping.Groups[0].GroupID, mapping.Members[0].MemberID, sso.DirectoryMembershipAdd)
		},
	} {
		_, c := groupApplyPolicyFixture(t)
		edit(&c)
		if got, err := newManagedReconcileGroupApplyPolicy(mapping, c); err == nil || got != nil {
			t.Fatal("unsupported or foreign original became Group withdrawal authority")
		}
	}
}
