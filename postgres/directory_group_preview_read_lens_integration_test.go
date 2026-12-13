//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5"
)

type directoryGroupPreviewReadProcessInput struct {
	Deployment directoryUserInventoryCustodyProcessInput
	UserBudget scim.SnapshotBudget
	Edges      []DirectoryGroupRoleEdge
}

func TestDirectoryGroupPreviewReadLensRestoresClosedReadsAcrossProcessRestart(t *testing.T) {
	const child = "SCIM_GROUP_PREVIEW_READ_PG_CHILD"
	if os.Getenv(child) == "1" {
		var input directoryGroupPreviewReadProcessInput
		if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
			t.Fatal(err)
		}
		// Recompose only the trusted fixture deployment; no new native source
		// observation or mutation/managed-work authority crosses this boundary.
		owner := directoryUserInventoryCustodyProcessOwner(t, input.Deployment)
		page, reads, err := owner.ContinueSealedDirectoryGroupInventoryPageWithPreviewReads(t.Context(), input.Deployment.Retained, input.Deployment.Budget)
		if err != nil {
			t.Fatal("restart could not restore original Group page/read lens", err)
		}
		users, err := reads.ReadUserInventory(t.Context(), input.UserBudget)
		if err != nil || !users.Complete {
			t.Fatal("restart could not read bounded whole-User inventory", err)
		}
		edges, err := reads.ReadGroupEdgeStates(t.Context(), input.Edges)
		if err != nil {
			t.Fatal("restart could not read exact direct Group edges", err)
		}
		epoch, err := reads.ReadSourceEpoch(t.Context())
		if err != nil {
			t.Fatal("restart could not recheck original source epoch", err)
		}
		fmt.Printf("group-preview-reads:%x\n", directoryGroupPreviewReadDigest(t, page, reads, users, edges, epoch))
		return
	}
	f, groups := nativeGroupsFixture(t)
	installDirectorySourceEpoch(t, f)
	member, _ := createDirectoryObservedUser(t, f, "GroupPreviewLensMember")
	absent, _ := createDirectoryObservedUser(t, f, "GroupPreviewLensAbsent")
	group := createDirectoryInventoryGroup(t, f, groups, "GroupPreviewLensLive", `,"members":[{"type":"User","value":"`+member.ResourceID+`"}]`)
	deleted := createDirectoryInventoryGroup(t, f, groups, "GroupPreviewLensDeleted", "")
	if _, err := groups.Execute(f.ctx, groupRequest(f, scim.GroupDelete, groupID(t, deleted), deleted.ETag, "", "")); err != nil {
		t.Fatal(err)
	}
	observation, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	groupBudget := scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}
	userBudget := scim.SnapshotBudget{Resources: 2, Bytes: f.config.Limits.SnapshotBytes}
	first, err := groups.ReadDirectoryGroupInventoryPage(f.ctx, observation, groupBudget)
	if err != nil || first.Complete || len(first.Groups) != 1 {
		t.Fatal("actual original Group page", err)
	}
	retained, err := groups.SealDirectoryGroupInventoryPageCursor(f.ctx, first.Next)
	if err != nil {
		t.Fatal(err)
	}
	wantPage, err := groups.ContinueDirectoryGroupInventoryPage(f.ctx, first.Next, groupBudget)
	if err != nil {
		t.Fatal(err)
	}
	wantUsers, err := groups.ReadDirectoryUserInventory(f.ctx, observation, userBudget)
	if err != nil || !wantUsers.Complete || len(wantUsers.Users) != 2 {
		t.Fatal("actual bounded whole-User inventory", err)
	}
	edges := []DirectoryGroupRoleEdge{
		{GroupID: groupID(t, group), MemberResourceID: member.ResourceID, UserID: member.UserID},
		{GroupID: groupID(t, group), MemberResourceID: absent.ResourceID, UserID: absent.UserID},
		{GroupID: groupID(t, deleted), MemberResourceID: member.ResourceID, UserID: member.UserID},
	}
	wantEdges, err := groups.ReadDirectoryGroupEdgeStates(f.ctx, observation, edges)
	if err != nil || !reflect.DeepEqual(wantEdges, []DirectoryGroupEdgeState{DirectoryGroupEdgePresent, DirectoryGroupEdgeAbsent, DirectoryGroupEdgeAbsent}) {
		t.Fatal("actual direct Group-edge states", err)
	}
	before := directoryGroupInventoryState(t, f)
	page, overflowReads, err := groups.ContinueSealedDirectoryGroupInventoryPageWithPreviewReads(f.ctx, retained, scim.SnapshotBudget{Resources: 1, Bytes: 1})
	if err != nil || !reflect.DeepEqual(page, DirectoryGroupInventoryPage{}) || overflowReads.cursor != first.Next {
		t.Fatal("Group byte overflow changed retry behavior or lost original read lens", err)
	}
	if users, err := overflowReads.ReadUserInventory(f.ctx, userBudget); err != nil || !reflect.DeepEqual(users, wantUsers) {
		t.Fatal("byte-overflow lens did not retain bounded original User reads", err)
	}
	if users, err := overflowReads.ReadUserInventory(f.ctx, scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}); err != nil || !reflect.DeepEqual(users, DirectoryUserInventory{}) {
		t.Fatal("User overflow disclosed a prefix", err)
	}
	if states, err := overflowReads.ReadGroupEdgeStates(f.ctx, make([]DirectoryGroupRoleEdge, maximumDirectoryGroupRoleEdges+1)); err == nil || states != nil {
		t.Fatal("read lens bypassed native edge cardinality bound", err)
	}
	input, err := json.Marshal(directoryGroupPreviewReadProcessInput{
		Deployment: directoryUserInventoryCustodyProcessInput{Database: f.pool.Raw().Config().ConnConfig.Database,
			Expiry: f.config.CredentialExpiresAt, Retained: retained, Budget: groupBudget},
		UserBudget: userBudget, Edges: edges,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(input)
	command := exec.CommandContext(f.ctx, os.Args[0], "-test.run=^TestDirectoryGroupPreviewReadLensRestoresClosedReadsAcrossProcessRestart$")
	command.Env = append(os.Environ(), child+"=1")
	command.Stdin = bytes.NewReader(input)
	output, err := command.CombinedOutput()
	wantLens := DirectoryGroupPreviewReadLens{owner: groups, cursor: first.Next}
	marker := fmt.Sprintf("group-preview-reads:%x\n", directoryGroupPreviewReadDigest(t, wantPage, wantLens, wantUsers, wantEdges, first.Epoch))
	if err != nil || !bytes.Contains(output, []byte(marker)) {
		t.Fatal("restart changed exact original source, page, User inventory, direct edges or epoch", err, string(output))
	}
	if directoryGroupInventoryState(t, f) != before {
		t.Fatal("closed preview reads changed native state, grants, audit or receipts")
	}
}

func directoryGroupPreviewReadDigest(t testing.TB, page DirectoryGroupInventoryPage, lens DirectoryGroupPreviewReadLens, users DirectoryUserInventory, edges []DirectoryGroupEdgeState, epoch DirectorySourceEpoch) [32]byte {
	t.Helper()
	hash := sha256.New()
	fmt.Fprintf(hash, "page:%x original:%x users-complete:%t epoch:%q:%q:%q:%q:%d:%d\n",
		directoryGroupInventoryCustodyPageDigest(t, page), directoryUserInventoryCustodyDigest(t, lens.cursor.source), users.Complete,
		epoch.Scope.TenantID, epoch.Scope.OrganizationID, epoch.Scope.ProviderID, epoch.Scope.ConnectionID, epoch.ConnectionVersion, epoch.Revision)
	for _, user := range users.Users {
		fmt.Fprintf(hash, "user:%q:%q:%d:%q:%d:%q\n", user.ResourceID, user.UserID, user.State, user.Revision, user.Generation, user.CommandID)
	}
	for _, edge := range edges {
		fmt.Fprintf(hash, "edge:%d\n", edge)
	}
	var digest [32]byte
	copy(digest[:], hash.Sum(nil))
	return digest
}

func TestDirectoryGroupPreviewReadLensDeniesDriftWithoutDisclosingResults(t *testing.T) {
	for _, mode := range []string{"Group epoch changed", "User epoch changed", "withdrawn connection", "foreign owner", "expired original"} {
		t.Run(mode, func(t *testing.T) {
			f, groups := nativeGroupsFixture(t)
			installDirectorySourceEpoch(t, f)
			member, _ := createDirectoryObservedUser(t, f, "GroupLensDriftMember")
			group := createDirectoryInventoryGroup(t, f, groups, "GroupLensDriftOne", `,"members":[{"type":"User","value":"`+member.ResourceID+`"}]`)
			createDirectoryInventoryGroup(t, f, groups, "GroupLensDriftTwo", "")
			observation, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
			if err != nil {
				t.Fatal(err)
			}
			budget := scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}
			first, err := groups.ReadDirectoryGroupInventoryPage(f.ctx, observation, budget)
			if err != nil || first.Complete {
				t.Fatal(err)
			}
			retained, err := groups.SealDirectoryGroupInventoryPageCursor(f.ctx, first.Next)
			if err != nil {
				t.Fatal(err)
			}
			_, lens, err := groups.ContinueSealedDirectoryGroupInventoryPageWithPreviewReads(f.ctx, retained, budget)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "Group epoch changed":
				createDirectoryInventoryGroup(t, f, groups, "GroupLensLaterCommit", "")
			case "User epoch changed":
				createDirectoryObservedUser(t, f, "GroupLensLaterUser")
			case "withdrawn connection":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET state='revoked',version=version+1 WHERE connection_id=$1`, f.config.Scope.ConnectionID); err != nil {
					t.Fatal(err)
				}
			case "foreign owner":
				config := f.config
				config.Scope.ConnectionID = "other-lens-connection"
				native, err := NewService(f.pool, config, f.keys)
				if err != nil {
					t.Fatal(err)
				}
				lens.owner, err = NewGroupsService(native, 0)
				if err != nil {
					t.Fatal(err)
				}
			case "expired original":
				lens.cursor.source.admission.ValidUntil = time.Now().Add(-time.Second)
			}
			before := directoryGroupInventoryState(t, f)
			if users, err := lens.ReadUserInventory(f.ctx, budget); err == nil || !reflect.DeepEqual(users, DirectoryUserInventory{}) {
				t.Fatal("changed original disclosed User inventory", err)
			}
			for _, selection := range [][]string{{member.ResourceID}, {member.ResourceID, groupID(t, group)}} {
				if users, err := lens.ReadUsersByResourceIDs(f.ctx, selection, budget); err == nil || !reflect.DeepEqual(users, DirectoryUserInventory{}) {
					t.Fatal("changed original disclosed targeted Users or an overflow result", err)
				}
			}
			if states, err := lens.ReadGroupEdgeStates(f.ctx, []DirectoryGroupRoleEdge{{GroupID: groupID(t, group), MemberResourceID: member.ResourceID, UserID: member.UserID}}); err == nil || states != nil {
				t.Fatal("changed original disclosed Group edges", err)
			}
			if epoch, err := lens.ReadSourceEpoch(f.ctx); err == nil || epoch != (DirectorySourceEpoch{}) {
				t.Fatal("changed original disclosed a new source epoch", err)
			}
			if directoryGroupInventoryState(t, f) != before {
				t.Fatal("denied preview reads changed native state")
			}
		})
	}
}

type directoryGroupPreviewOwnerBarrier struct {
	armed            atomic.Bool
	once             sync.Once
	entered, release chan struct{}
}

func (*directoryGroupPreviewOwnerBarrier) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, snapshotQueryKey{}, data.SQL)
}

func (b *directoryGroupPreviewOwnerBarrier) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	sql, _ := ctx.Value(snapshotQueryKey{}).(string)
	if !b.armed.Load() || !strings.Contains(sql, "clock_timestamp() FROM scim.connections WHERE") {
		return
	}
	b.once.Do(func() {
		close(b.entered)
		select {
		case <-b.release:
		case <-ctx.Done():
		}
	})
}

func TestDirectoryGroupPreviewReadLensFinalOwnerRecheckRejectsConcurrentProjection(t *testing.T) {
	for _, operation := range []string{"epoch", "targeted Users", "targeted resource overflow", "targeted byte overflow"} {
		t.Run(operation, func(t *testing.T) {
			f, ordinary := nativeGroupsFixture(t)
			installDirectorySourceEpoch(t, f)
			member, _ := createDirectoryObservedUser(t, f, "GroupLensOwnerMember")
			other, _ := createDirectoryObservedUser(t, f, "GroupLensOwnerOtherMember")
			createDirectoryInventoryGroup(t, f, ordinary, "GroupLensOwnerOriginalOne", "")
			createDirectoryInventoryGroup(t, f, ordinary, "GroupLensOwnerOriginalTwo", "")
			observation, err := ordinary.ObserveDirectorySource(f.ctx, f.config.Scope)
			if err != nil {
				t.Fatal(err)
			}
			budget := scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}
			first, err := ordinary.ReadDirectoryGroupInventoryPage(f.ctx, observation, budget)
			if err != nil || first.Complete {
				t.Fatal(err)
			}
			retained, err := ordinary.SealDirectoryGroupInventoryPageCursor(f.ctx, first.Next)
			if err != nil {
				t.Fatal(err)
			}
			barrier := &directoryGroupPreviewOwnerBarrier{entered: make(chan struct{}), release: make(chan struct{})}
			var release sync.Once
			unblock := func() { release.Do(func() { close(barrier.release) }) }
			defer unblock()
			pool, err := database.Connect(f.ctx, database.Config{DSN: os.Getenv("SCIM_POSTGRES_TEST_DSN"), MaxConns: 3, Configure: func(c *database.PoolConfig) error {
				c.ConnConfig.Database = f.pool.Raw().Config().ConnConfig.Database
				c.ConnConfig.Tracer = barrier
				return nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				if err := pool.Close(ctx); err != nil {
					t.Error("preview owner-check pool cleanup", err)
				}
			}()
			native, err := NewService(pool, f.config, f.keys)
			if err != nil {
				t.Fatal(err)
			}
			groups, err := NewGroupsService(native, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, lens, err := groups.ContinueSealedDirectoryGroupInventoryPageWithPreviewReads(f.ctx, retained, budget)
			if err != nil {
				t.Fatal(err)
			}
			barrier.armed.Store(true)
			type outcome struct {
				epoch DirectorySourceEpoch
				users DirectoryUserInventory
				err   error
			}
			results := make(chan outcome, 1)
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				var result outcome
				switch operation {
				case "epoch":
					result.epoch, result.err = lens.ReadSourceEpoch(f.ctx)
				case "targeted Users":
					result.users, result.err = lens.ReadUsersByResourceIDs(f.ctx, []string{member.ResourceID}, budget)
				case "targeted resource overflow":
					result.users, result.err = lens.ReadUsersByResourceIDs(f.ctx, []string{member.ResourceID, other.ResourceID}, budget)
				case "targeted byte overflow":
					result.users, result.err = lens.ReadUsersByResourceIDs(f.ctx, []string{member.ResourceID}, scim.SnapshotBudget{Resources: 1, Bytes: 1})
				}
				results <- result
			}()
			defer func() {
				unblock()
				select {
				case <-finished:
				case <-f.ctx.Done():
					t.Error("preview owner-check reader did not terminate")
				}
			}()
			select {
			case <-barrier.entered:
			case got := <-results:
				t.Fatal("final source-owner recheck was not reached", got.err)
			case <-f.ctx.Done():
				t.Fatal("final source-owner recheck timed out")
			}
			// This normal native projection changes only the inventory epoch, not any
			// owner/configuration version being checked by the paused reader.
			createDirectoryInventoryGroup(t, f, ordinary, "GroupLensOwnerConcurrentCommit", "")
			before := directoryGroupInventoryState(t, f)
			unblock()
			select {
			case got := <-results:
				if got.err == nil || got.epoch != (DirectorySourceEpoch{}) || !reflect.DeepEqual(got.users, DirectoryUserInventory{}) {
					t.Fatal("projection committed during owner checks disclosed the stale original epoch", got.err)
				}
			case <-f.ctx.Done():
				t.Fatal("final source-owner recheck did not finish")
			}
			if directoryGroupInventoryState(t, f) != before {
				t.Fatal("denied final source check changed native state")
			}
		})
	}
}
