package scimpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

func TestDirectoryUserInventoryPageRejectsMissingForeignAndExpiredSource(t *testing.T) {
	service, original := directorySourceTestObservation()
	foreign, _ := directorySourceTestObservation()
	expired := original
	expired.admission.connection.AuthorityValidUntil = time.Now().Add(-time.Second)
	for _, test := range []struct {
		name        string
		service     *GroupsService
		observation DirectorySourceObservation
		ctx         context.Context
	}{
		{"missing service", nil, original, context.Background()},
		{"missing observation", service, DirectorySourceObservation{}, context.Background()},
		{"foreign service", foreign, original, context.Background()},
		{"expired observation", service, expired, context.Background()},
		{"missing context", service, original, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			page, err := test.service.ReadDirectoryUserInventoryPage(test.ctx, test.observation, scim.SnapshotBudget{Resources: 1, Bytes: 1})
			if err == nil || !reflect.DeepEqual(page, DirectoryUserInventoryPage{}) {
				t.Fatal("invalid original source disclosed a page or successor", err)
			}
		})
	}
}

func TestDirectoryUserInventoryPageCursorRetainsOriginalNativeCustody(t *testing.T) {
	service, source := directorySourceTestObservation()
	service.native.profile = sha256.Sum256([]byte("native source profile"))
	snapshot, err := service.native.captureAdmission(t.Context(), source.admission)
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	cursor := DirectoryUserInventoryPageCursor{profile: service.native.profile, admission: snapshot,
		epoch: DirectorySourceEpoch{Scope: service.native.config().Scope, ConnectionVersion: 1, Revision: 7}, after: string(id)}
	restarted := *service.native
	restored, err := cursor.restore(&restarted)
	if err != nil || restored.source != &restarted || restored.admission != source.admission {
		t.Fatal("reconstructed owner changed original authority or deadline", err)
	}
	for _, test := range []struct {
		name   string
		change func(*DirectoryUserInventoryPageCursor)
	}{
		{"zero", func(c *DirectoryUserInventoryPageCursor) { *c = DirectoryUserInventoryPageCursor{} }},
		{"foreign profile", func(c *DirectoryUserInventoryPageCursor) { c.profile[0] ^= 1 }},
		{"changed provider fence", func(c *DirectoryUserInventoryPageCursor) { c.providerDeletionFence = true }},
		{"foreign scope", func(c *DirectoryUserInventoryPageCursor) { c.epoch.Scope.ConnectionID = "other" }},
		{"changed connection", func(c *DirectoryUserInventoryPageCursor) { c.epoch.ConnectionVersion++ }},
		{"missing epoch", func(c *DirectoryUserInventoryPageCursor) { c.epoch.Revision = 0 }},
		{"invalid keyset", func(c *DirectoryUserInventoryPageCursor) { c.after = "not-a-resource-id" }},
		{"missing authority", func(c *DirectoryUserInventoryPageCursor) { c.admission.AuthorizationEpoch = 0 }},
		{"expired original", func(c *DirectoryUserInventoryPageCursor) { c.admission.ValidUntil = time.Now().Add(-time.Second) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := cursor
			test.change(&changed)
			if result, err := changed.restore(&restarted); err == nil || result != (DirectorySourceObservation{}) {
				t.Fatal("invalid cursor restored usable source custody", err)
			}
		})
	}
}

func TestDirectoryUserInventoryPageProtectsImplicitSerialization(t *testing.T) {
	for _, value := range []any{DirectoryUserInventoryPage{}, DirectoryUserInventoryPageCursor{after: "private-id"}} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			text := fmt.Sprintf(format, value)
			if text != "scimpostgres.DirectoryUserInventoryPage(redacted)" && text != "scimpostgres.DirectoryUserInventoryPageCursor(redacted)" {
				t.Fatal("page or continuation disclosed source identities", text)
			}
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("page or continuation implicitly serialized")
		}
	}
}
