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

func TestDirectoryGroupInventoryRejectsMissingForeignAndExpiredSource(t *testing.T) {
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
			got, err := test.service.ReadDirectoryGroupInventory(test.ctx, test.observation, scim.SnapshotBudget{Resources: 1, Bytes: 1})
			if err == nil || !reflect.DeepEqual(got, DirectoryGroupInventory{}) {
				t.Fatal("invalid original source disclosed an inventory or its budget result", err)
			}
		})
	}
}

func TestDirectoryGroupInventoryClassifiesNativeMetadataAndDirectReferences(t *testing.T) {
	id, _ := identity.NewSubjectID()
	user, _ := identity.NewSubjectID()
	child, _ := identity.NewSubjectID()
	command, _ := identity.NewCommandID()
	version, _ := identity.NewCommandID()
	revision := scim.Version(`"` + string(version) + `"`)
	const baseURL = "https://directory.example/scim/v2"
	created := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name    string
		deleted bool
		members []any
		want    []DirectoryGroupMemberReference
	}{
		{"direct User and nested Group", false, []any{
			map[string]any{"value": string(user), "type": "User", "$ref": baseURL + "/Users/" + string(user)},
			map[string]any{"value": string(child), "type": "Group", "$ref": baseURL + "/Groups/" + string(child)},
		}, []DirectoryGroupMemberReference{{ResourceID: string(user), Type: "User"}, {ResourceID: string(child), Type: "Group"}}},
		{"empty live Group", false, nil, nil},
		{"retained deletion", true, nil, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			attributes := map[string]any{"displayName": "Inventory Group"}
			if test.members != nil {
				attributes["members"] = test.members
			}
			wire, err := json.Marshal(scim.Resource{ID: string(id), Version: revision, Schemas: []string{"urn:ietf:params:scim:schemas:core:2.0:Group"}, CreatedAt: created, LastModified: created, Attributes: attributes})
			if err != nil {
				t.Fatal(err)
			}
			wantRevision := revision
			if test.deleted {
				wire = []byte("null")
				wantRevision = scim.Version(`"` + string(command) + `"`)
			}
			got, err := classifyDirectoryInventoryGroup(string(id), string(command), 9, test.deleted, wire, baseURL)
			want := DirectoryGroupInventoryEntry{ResourceID: string(id), Deleted: test.deleted, Revision: wantRevision, Generation: 9, CommandID: command, Members: test.want}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatal("inventory lost exact native metadata or direct reference types", got, err)
			}
			for _, b := range wire {
				if b != 0 {
					t.Fatal("stored private payload was not cleared after classification")
				}
			}
		})
	}
}

func TestDirectoryGroupInventoryRedactsFormattingAndRejectsSerialization(t *testing.T) {
	member := DirectoryGroupMemberReference{ResourceID: "private-member", Type: "User"}
	entry := DirectoryGroupInventoryEntry{ResourceID: "private-group", Members: []DirectoryGroupMemberReference{member}}
	for _, test := range []struct {
		value any
		name  string
	}{
		{member, "DirectoryGroupMemberReference"},
		{entry, "DirectoryGroupInventoryEntry"},
		{DirectoryGroupInventory{Groups: []DirectoryGroupInventoryEntry{entry}, Complete: true}, "DirectoryGroupInventory"},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if fmt.Sprintf(verb, test.value) != "scimpostgres."+test.name+"(redacted)" {
				t.Fatal("formatted private inventory identifiers")
			}
		}
		if wire, err := json.Marshal(test.value); err == nil || len(wire) != 0 {
			t.Fatal("serialized private inventory identifiers")
		}
	}
}

func TestDirectoryGroupInventoryRejectsMalformedStoredRowsAndMembers(t *testing.T) {
	id, _ := identity.NewSubjectID()
	member, _ := identity.NewSubjectID()
	command, _ := identity.NewCommandID()
	const baseURL = "https://directory.example/scim/v2"
	created := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	valid := scim.Resource{ID: string(id), Version: scim.Version(`"` + string(command) + `"`), Schemas: []string{"urn:ietf:params:scim:schemas:core:2.0:Group"}, CreatedAt: created, LastModified: created, Attributes: map[string]any{"displayName": "Inventory Group"}}
	validMember := map[string]any{"value": string(member), "type": "User", "$ref": baseURL + "/Users/" + string(member)}
	for _, test := range []struct {
		name       string
		resource   string
		command    string
		generation int64
		deleted    bool
		change     func(*scim.Resource)
		wire       []byte
	}{
		{name: "malformed resource ID", resource: "invalid", command: string(command), generation: 1, deleted: true, wire: []byte("null")},
		{name: "malformed command", resource: string(id), command: "invalid", generation: 1, deleted: true, wire: []byte("null")},
		{name: "missing generation", resource: string(id), command: string(command), deleted: true, wire: []byte("null")},
		{name: "negative generation", resource: string(id), command: string(command), generation: -1, deleted: true, wire: []byte("null")},
		{name: "noncanonical tombstone", resource: string(id), command: string(command), generation: 1, deleted: true, wire: []byte(" null ")},
		{name: "live null", resource: string(id), command: string(command), generation: 1, wire: []byte("null")},
		{name: "mismatched resource", change: func(r *scim.Resource) { r.ID = string(member) }},
		{name: "noncanonical revision", change: func(r *scim.Resource) { r.Version = "not-an-etag" }},
		{name: "wrong schema", change: func(r *scim.Resource) { r.Schemas = []string{"urn:ietf:params:scim:schemas:core:2.0:User"} }},
		{name: "duplicate schema", change: func(r *scim.Resource) { r.Schemas = append(r.Schemas, r.Schemas[0]) }},
		{name: "missing creation time", change: func(r *scim.Resource) { r.CreatedAt = time.Time{} }},
		{name: "backward modification time", change: func(r *scim.Resource) { r.LastModified = created.Add(-time.Second) }},
		{name: "invalid member list", change: func(r *scim.Resource) { r.Attributes["members"] = "invalid" }},
		{name: "nonobject member", change: func(r *scim.Resource) { r.Attributes["members"] = []any{"invalid"} }},
		{name: "duplicate member", change: func(r *scim.Resource) { r.Attributes["members"] = []any{validMember, validMember} }},
		{name: "invalid member ID", change: func(r *scim.Resource) {
			r.Attributes["members"] = []any{map[string]any{"value": "invalid", "type": "User", "$ref": baseURL + "/Users/invalid"}}
		}},
		{name: "invalid member type", change: func(r *scim.Resource) {
			r.Attributes["members"] = []any{map[string]any{"value": string(member), "type": "user", "$ref": baseURL + "/Users/" + string(member)}}
		}},
		{name: "foreign member reference", change: func(r *scim.Resource) {
			r.Attributes["members"] = []any{map[string]any{"value": string(member), "type": "User", "$ref": "https://elsewhere.example/Users/" + string(member)}}
		}},
		{name: "oversized member list", change: func(r *scim.Resource) {
			members := make([]any, scim.DefaultGroupMembers+1)
			for i := range members {
				members[i] = validMember
			}
			r.Attributes["members"] = members
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			wire := test.wire
			if test.change != nil {
				r := valid
				r.Schemas = append([]string(nil), valid.Schemas...)
				r.Attributes = map[string]any{"displayName": "Inventory Group"}
				test.change(&r)
				var err error
				wire, err = json.Marshal(r)
				if err != nil {
					t.Fatal(err)
				}
				test.resource, test.command, test.generation = string(id), string(command), 1
			}
			got, err := classifyDirectoryInventoryGroup(test.resource, test.command, test.generation, test.deleted, wire, baseURL)
			if err == nil || !reflect.DeepEqual(got, DirectoryGroupInventoryEntry{}) {
				t.Fatal("malformed stored Group disclosed a usable entry", err)
			}
		})
	}
}
