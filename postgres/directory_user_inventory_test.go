package scimpostgres

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

func TestDirectoryUserInventoryRejectsMissingForeignAndExpiredSource(t *testing.T) {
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
			result, err := test.service.ReadDirectoryUserInventory(test.ctx, test.observation, scim.SnapshotBudget{Resources: 1, Bytes: 1})
			if err == nil || !reflect.DeepEqual(result, DirectoryUserInventory{}) {
				t.Fatal("invalid original source disclosed an inventory or its budget result", err)
			}
		})
	}
}

func TestDirectoryUserInventoryClassifiesExactPersistedIdentityAndRevision(t *testing.T) {
	resource, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	version, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	const local = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	revision := scim.Version(`"` + string(version) + `"`)
	created := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name    string
		active  any
		present bool
		deleted bool
		want    DirectoryUserMembershipState
	}{
		{"active", true, true, false, DirectoryMembershipUserActive},
		{"inactive", false, true, false, DirectoryMembershipUserInactive},
		{"unproven activity", nil, false, false, 0},
		{"retained deletion", nil, false, true, DirectoryMembershipUserDeleted},
	} {
		t.Run(test.name, func(t *testing.T) {
			attributes := map[string]any{"userName": "inventory-user"}
			if test.present {
				attributes["active"] = test.active
			}
			wire, err := json.Marshal(scim.Resource{ID: string(resource), Version: revision, Schemas: []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, CreatedAt: created, LastModified: created, Attributes: attributes})
			if err != nil {
				t.Fatal(err)
			}
			wantRevision := revision
			if test.deleted {
				wire = []byte("null")
				wantRevision = scim.Version(`"` + string(command) + `"`)
			} else if !test.present {
				wantRevision = ""
			}
			want := DirectoryUserInventoryEntry{ResourceID: string(resource), UserID: local, State: test.want, Revision: wantRevision, Generation: 7, CommandID: command}
			got, err := classifyDirectoryInventoryUser(string(resource), local, string(command), 7, test.deleted, wire)
			if err != nil || got != want {
				t.Fatal("inventory changed exact native identity, local mapping, state or revision", got, err)
			}
			for _, verb := range []string{"%v", "%+v", "%#v"} {
				if text := fmt.Sprintf(verb, got); text != "scimpostgres.DirectoryUserInventoryEntry(redacted)" {
					t.Fatal("inventory entry disclosed identities or revision", verb)
				}
			}
		})
	}
}

func TestDirectoryUserInventoryRejectsMalformedStoredRows(t *testing.T) {
	resource, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, resource, local, command string
		generation                     int64
		wire                           []byte
	}{
		{"missing resource", "", "local", string(command), 1, []byte("null")},
		{"malformed resource", "not-native", "local", string(command), 1, []byte("null")},
		{"missing local identity", string(resource), "", string(command), 1, []byte("null")},
		{"malformed local identity", string(resource), "local user", string(command), 1, []byte("null")},
		{"missing command", string(resource), "local", "", 1, []byte("null")},
		{"missing generation", string(resource), "local", string(command), 0, []byte("null")},
		{"negative generation", string(resource), "local", string(command), -1, []byte("null")},
		{"noncanonical deletion", string(resource), "local", string(command), 1, []byte("{}")},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := classifyDirectoryInventoryUser(test.resource, test.local, test.command, test.generation, true, test.wire)
			if err == nil || got != (DirectoryUserInventoryEntry{}) {
				t.Fatal("malformed stored row yielded a usable inventory entry", err)
			}
		})
	}
}
