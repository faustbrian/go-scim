package scimpostgres

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

	scim "github.com/faustbrian/go-scim"
)

func TestDirectoryGroupInventoryPageRejectsMissingForeignAndExpiredSource(t *testing.T) {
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
			page, err := test.service.ReadDirectoryGroupInventoryPage(test.ctx, test.observation, scim.SnapshotBudget{Resources: 1, Bytes: 1})
			if err == nil || !reflect.DeepEqual(page, DirectoryGroupInventoryPage{}) {
				t.Fatal("invalid original source disclosed a Group page or successor", err)
			}
		})
	}
}

func TestDirectoryGroupInventoryPageRejectsZeroContinuation(t *testing.T) {
	service, _ := directorySourceTestObservation()
	page, err := service.ContinueDirectoryGroupInventoryPage(t.Context(), DirectoryGroupInventoryPageCursor{}, scim.SnapshotBudget{Resources: 1, Bytes: 1})
	if err == nil || !reflect.DeepEqual(page, DirectoryGroupInventoryPage{}) {
		t.Fatal("zero Group cursor restored usable source custody", err)
	}
}

func TestDirectoryGroupInventoryPageProtectsImplicitSerialization(t *testing.T) {
	for _, value := range []any{DirectoryGroupInventoryPage{}, DirectoryGroupInventoryPageCursor{}} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			text := fmt.Sprintf(format, value)
			if text != "scimpostgres.DirectoryGroupInventoryPage(redacted)" && text != "scimpostgres.DirectoryGroupInventoryPageCursor(redacted)" {
				t.Fatal("Group page or continuation disclosed source identities", text)
			}
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("Group page or continuation implicitly serialized")
		}
	}
}
