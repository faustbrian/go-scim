package scimpostgres

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestDirectorySourceEpochRejectsMissingForeignAndExpiredSource(t *testing.T) {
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
			result, err := test.service.ReadDirectorySourceEpoch(test.ctx, test.observation)
			if err == nil || result != (DirectorySourceEpoch{}) {
				t.Fatal("invalid original source disclosed an epoch", err)
			}
		})
	}
}

func TestDirectorySourceEpochProtectsImplicitSerialization(t *testing.T) {
	epoch := DirectorySourceEpoch{ConnectionVersion: 7, Revision: 12}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if got := fmt.Sprintf(format, epoch); got != "scimpostgres.DirectorySourceEpoch(redacted)" {
			t.Fatal("epoch disclosed source metadata", got)
		}
	}
	if _, err := json.Marshal(epoch); err == nil {
		t.Fatal("epoch implicitly serialized source metadata")
	}
}
