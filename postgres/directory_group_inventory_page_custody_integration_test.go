//go:build integration

package scimpostgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"testing"

	scim "github.com/faustbrian/go-scim"
)

func TestDirectoryGroupInventoryPageCustodyContinuesRealPagesAcrossProcessRestart(t *testing.T) {
	const child = "SCIM_GROUP_INVENTORY_CUSTODY_PG_CHILD"
	if os.Getenv(child) == "1" {
		var input directoryUserInventoryCustodyProcessInput
		if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
			t.Fatal(err)
		}
		// Reuse only the fixture's trusted deployment composition. This new
		// process has no original cursor or fresh source observation.
		owner := directoryUserInventoryCustodyProcessOwner(t, input)
		retained := input.Retained
		for pages := 0; pages < 4; pages++ {
			page, err := owner.ContinueSealedDirectoryGroupInventoryPage(t.Context(), retained, input.Budget)
			if err != nil {
				t.Fatal("fresh process could not read actual Group successor", err)
			}
			fmt.Printf("group-inventory-page:%x\n", directoryGroupInventoryCustodyPageDigest(t, page))
			if page.Complete {
				return
			}
			retained, err = owner.SealDirectoryGroupInventoryPageCursor(t.Context(), page.Next)
			if err != nil {
				t.Fatal(err)
			}
		}
		t.Fatal("Group restart traversal did not terminate within the fixture bound")
	}
	f, groups := nativeGroupsFixture(t)
	installDirectorySourceEpoch(t, f)
	user, _ := createDirectoryObservedUser(t, f, "GroupCustodyRestartUser")
	childGroup := createDirectoryInventoryGroup(t, f, groups, "GroupCustodyRestartChild", `,"members":[{"type":"User","value":"`+user.ResourceID+`"}]`)
	createDirectoryInventoryGroup(t, f, groups, "GroupCustodyRestartParent", `,"members":[{"type":"User","value":"`+user.ResourceID+`"},{"type":"Group","value":"`+groupID(t, childGroup)+`"}]`)
	createDirectoryInventoryGroup(t, f, groups, "GroupCustodyRestartEmpty", "")
	deleted := createDirectoryInventoryGroup(t, f, groups, "GroupCustodyRestartDeleted", "")
	if _, err := groups.Execute(f.ctx, groupRequest(f, scim.GroupDelete, groupID(t, deleted), deleted.ETag, "", "")); err != nil {
		t.Fatal(err)
	}
	observation, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	budget := scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}
	first, err := groups.ReadDirectoryGroupInventoryPage(f.ctx, observation, budget)
	if err != nil || first.Complete || len(first.Groups) != 1 {
		t.Fatal("actual original Group page", err)
	}
	retained, err := groups.SealDirectoryGroupInventoryPageCursor(f.ctx, first.Next)
	if err != nil {
		t.Fatal(err)
	}
	before := directoryGroupInventoryState(t, f)
	// An insufficient byte budget discloses no page or successor. Retained
	// bytes remain replayable with the original budget and original admission.
	if page, err := groups.ContinueSealedDirectoryGroupInventoryPage(f.ctx, retained, scim.SnapshotBudget{Resources: 1, Bytes: 1}); err != nil || !reflect.DeepEqual(page, DirectoryGroupInventoryPage{}) {
		t.Fatal("byte overflow disclosed Group progress", err)
	}
	want := &bytes.Buffer{}
	cursor := first.Next
	for pages := 0; ; pages++ {
		if pages >= 4 {
			t.Fatal("typed fixture traversal did not terminate")
		}
		page, err := groups.ContinueDirectoryGroupInventoryPage(f.ctx, cursor, budget)
		if err != nil || page.Epoch != first.Epoch {
			t.Fatal("actual expected Group successor", err)
		}
		fmt.Fprintf(want, "group-inventory-page:%x\n", directoryGroupInventoryCustodyPageDigest(t, page))
		if page.Complete {
			if page.Next != (DirectoryGroupInventoryPageCursor{}) {
				t.Fatal("complete Group traversal retained a successor")
			}
			break
		}
		if page.Next.source.admission != first.Next.source.admission {
			t.Fatal("typed continuation renewed original authority")
		}
		cursor = page.Next
	}
	input, err := json.Marshal(directoryUserInventoryCustodyProcessInput{
		Database: f.pool.Raw().Config().ConnConfig.Database, Expiry: f.config.CredentialExpiresAt,
		Retained: retained, Budget: budget,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(input)
	command := exec.CommandContext(f.ctx, os.Args[0], "-test.run=^TestDirectoryGroupInventoryPageCustodyContinuesRealPagesAcrossProcessRestart$")
	command.Env = append(os.Environ(), child+"=1")
	command.Stdin = bytes.NewReader(input)
	output, err := command.CombinedOutput()
	if err != nil || !bytes.Contains(output, want.Bytes()) {
		t.Fatal("process restart changed Group references, tombstone, revisions, keyset, epoch or original admission", err, string(output))
	}
	if directoryGroupInventoryState(t, f) != before {
		t.Fatal("durable Group continuation changed native state, grants, audit or receipts")
	}
}

// Hash explicit test projections, not generic serialization of opaque values.
func directoryGroupInventoryCustodyPageDigest(t testing.TB, page DirectoryGroupInventoryPage) [32]byte {
	t.Helper()
	hash := sha256.New()
	epoch := page.Epoch
	fmt.Fprintf(hash, "epoch:%q:%q:%q:%q:%d:%d complete:%t next:%x\n", epoch.Scope.TenantID, epoch.Scope.OrganizationID,
		epoch.Scope.ProviderID, epoch.Scope.ConnectionID, epoch.ConnectionVersion, epoch.Revision, page.Complete,
		directoryUserInventoryCustodyDigest(t, page.Next.source))
	for _, group := range page.Groups {
		fmt.Fprintf(hash, "group:%q:%t:%q:%d:%q\n", group.ResourceID, group.Deleted, group.Revision, group.Generation, group.CommandID)
		for _, member := range group.Members {
			fmt.Fprintf(hash, "member:%q:%q\n", member.ResourceID, member.Type)
		}
	}
	var digest [32]byte
	copy(digest[:], hash.Sum(nil))
	return digest
}

func TestDirectoryGroupInventoryPageCustodyRejectsChangedLiveEpochAndAuthority(t *testing.T) {
	for _, mode := range []string{"old Group epoch", "old User epoch", "withdrawn connection", "foreign connection", "tampered custody"} {
		t.Run(mode, func(t *testing.T) {
			f, groups := nativeGroupsFixture(t)
			installDirectorySourceEpoch(t, f)
			for _, name := range []string{"GroupCustodyOriginalOne", "GroupCustodyOriginalTwo"} {
				createDirectoryInventoryGroup(t, f, groups, name, "")
			}
			observation, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
			if err != nil {
				t.Fatal(err)
			}
			budget := scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}
			page, err := groups.ReadDirectoryGroupInventoryPage(f.ctx, observation, budget)
			if err != nil || page.Complete {
				t.Fatal(err)
			}
			retained, err := groups.SealDirectoryGroupInventoryPageCursor(f.ctx, page.Next)
			if err != nil {
				t.Fatal(err)
			}
			config := f.config
			switch mode {
			case "old Group epoch":
				createDirectoryInventoryGroup(t, f, groups, "GroupCustodyLaterCommit", "")
			case "old User epoch":
				createDirectoryObservedUser(t, f, "GroupCustodyLaterUser")
			case "withdrawn connection":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET state='revoked',version=version+1 WHERE connection_id=$1`, f.config.Scope.ConnectionID); err != nil {
					t.Fatal(err)
				}
			case "foreign connection":
				config.Scope.ConnectionID = "group-custody-other-connection"
			case "tampered custody":
				retained[len(retained)-1] ^= 1
			}
			native, err := NewService(f.pool, config, f.keys)
			if err != nil {
				t.Fatal(err)
			}
			restarted, err := NewGroupsService(native, 0)
			if err != nil {
				t.Fatal(err)
			}
			before := directoryGroupInventoryState(t, f)
			got, err := restarted.ContinueSealedDirectoryGroupInventoryPage(f.ctx, retained, budget)
			if err == nil || !reflect.DeepEqual(got, DirectoryGroupInventoryPage{}) {
				t.Fatal("historical custody replaced exact current Group source authority or epoch", err)
			}
			if directoryGroupInventoryState(t, f) != before {
				t.Fatal("denied durable Group continuation changed native state")
			}
		})
	}
}
