package scimorganization_test

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	scimorganization "github.com/faustbrian/go-scim/organization"
)

func directoryGroupMappingObservation() scimorganization.DirectoryGroupMappingObservation {
	return scimorganization.DirectoryGroupMappingObservation{
		TenantID: "Tenant.A", OrganizationID: "Org.A", ProviderID: "Provider.A", ConnectionID: "Connection.A", MappingVersion: 7,
		GroupID: "Group.A", MemberID: "Member.A", UserID: "User.A",
	}
}

func TestDirectoryGroupMappingObservationSelectsConfiguredSnapshotAndExactLocalLink(t *testing.T) {
	config := directoryConfig()
	config.Groups = append(config.Groups, scimorganization.DirectoryGroupTeamMapping{GroupID: "group.A", TeamID: "Team.Case"})
	config.Members = append(config.Members, scimorganization.DirectoryMemberUserMapping{MemberID: "member.A", UserID: "User.Case"})
	mapper, err := scimorganization.NewDirectoryMapper(config)
	if err != nil {
		t.Fatal(err)
	}
	config.TenantID, config.OrganizationID, config.ProviderID, config.ConnectionID, config.MappingVersion = "changed", "changed", "changed", "changed", 99
	config.Groups[0] = scimorganization.DirectoryGroupTeamMapping{GroupID: "changed", TeamID: "changed"}
	config.Members[0] = scimorganization.DirectoryMemberUserMapping{MemberID: "changed", UserID: "changed"}
	for _, test := range []struct {
		name        string
		observation scimorganization.DirectoryGroupMappingObservation
		want        scimorganization.DirectoryGroupMappingTarget
	}{
		{"original snapshot", directoryGroupMappingObservation(), scimorganization.DirectoryGroupMappingTarget{TeamID: "Team.A", UserID: "User.A"}},
		{"explicit case-distinct source", func() scimorganization.DirectoryGroupMappingObservation {
			o := directoryGroupMappingObservation()
			o.GroupID, o.MemberID, o.UserID = "group.A", "member.A", "User.Case"
			return o
		}(), scimorganization.DirectoryGroupMappingTarget{TeamID: "Team.Case", UserID: "User.Case"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			original := test.observation
			got, err := mapper.SelectDirectoryGroupTarget(test.observation)
			if err != nil || got != test.want {
				t.Fatal("read-only selection lost the exact configured team and actual User link", got, err)
			}
			if test.observation != original {
				t.Fatal("selection changed the supplied observation")
			}
			got.TeamID, got.UserID = "changed", "changed"
			again, err := mapper.SelectDirectoryGroupTarget(original)
			if err != nil || again != test.want {
				t.Fatal("editing a detached target changed the immutable mapper", again, err)
			}
		})
	}
}

func TestDirectoryGroupMappingObservationDeniesDifferentScopeVersionSourceAndUserLink(t *testing.T) {
	mapper, err := scimorganization.NewDirectoryMapper(directoryConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		edit func(*scimorganization.DirectoryGroupMappingObservation)
	}{
		{"tenant", func(o *scimorganization.DirectoryGroupMappingObservation) { o.TenantID = "Tenant.Other" }},
		{"organization", func(o *scimorganization.DirectoryGroupMappingObservation) { o.OrganizationID = "Org.Other" }},
		{"provider", func(o *scimorganization.DirectoryGroupMappingObservation) { o.ProviderID = "Provider.Other" }},
		{"connection", func(o *scimorganization.DirectoryGroupMappingObservation) { o.ConnectionID = "Connection.Other" }},
		{"mapping version", func(o *scimorganization.DirectoryGroupMappingObservation) { o.MappingVersion++ }},
		{"group case", func(o *scimorganization.DirectoryGroupMappingObservation) { o.GroupID = "group.A" }},
		{"member case", func(o *scimorganization.DirectoryGroupMappingObservation) { o.MemberID = "member.A" }},
		{"user case", func(o *scimorganization.DirectoryGroupMappingObservation) { o.UserID = "user.A" }},
		{"unmapped group", func(o *scimorganization.DirectoryGroupMappingObservation) { o.GroupID = "unknown" }},
		{"unmapped member", func(o *scimorganization.DirectoryGroupMappingObservation) { o.MemberID = "unknown" }},
		{"different actual local link", func(o *scimorganization.DirectoryGroupMappingObservation) { o.UserID = "User.Other" }},
		{"source ID is not a local link", func(o *scimorganization.DirectoryGroupMappingObservation) { o.UserID = identity.UserID(o.MemberID) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			o := directoryGroupMappingObservation()
			test.edit(&o)
			got, err := mapper.SelectDirectoryGroupTarget(o)
			if !errors.Is(err, scimorganization.ErrMappingDenied) || got != (scimorganization.DirectoryGroupMappingTarget{}) {
				t.Fatal("different scope, source or actual User link selected a target", got, err)
			}
		})
	}
}

func TestDirectoryGroupMappingObservationRejectsMalformedInputsAndZeroMapper(t *testing.T) {
	mapper, err := scimorganization.NewDirectoryMapper(directoryConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		edit func(*scimorganization.DirectoryGroupMappingObservation)
	}{
		{"zero observation", func(o *scimorganization.DirectoryGroupMappingObservation) {
			*o = scimorganization.DirectoryGroupMappingObservation{}
		}},
		{"empty tenant", func(o *scimorganization.DirectoryGroupMappingObservation) { o.TenantID = "" }},
		{"empty organization", func(o *scimorganization.DirectoryGroupMappingObservation) { o.OrganizationID = "" }},
		{"empty provider", func(o *scimorganization.DirectoryGroupMappingObservation) { o.ProviderID = "" }},
		{"empty connection", func(o *scimorganization.DirectoryGroupMappingObservation) { o.ConnectionID = "" }},
		{"zero mapping version", func(o *scimorganization.DirectoryGroupMappingObservation) { o.MappingVersion = 0 }},
		{"empty group", func(o *scimorganization.DirectoryGroupMappingObservation) { o.GroupID = "" }},
		{"empty member", func(o *scimorganization.DirectoryGroupMappingObservation) { o.MemberID = "" }},
		{"empty actual link", func(o *scimorganization.DirectoryGroupMappingObservation) { o.UserID = "" }},
		{"whitespace group", func(o *scimorganization.DirectoryGroupMappingObservation) { o.GroupID = " Group.A" }},
		{"control member", func(o *scimorganization.DirectoryGroupMappingObservation) { o.MemberID = "Member\x7f" }},
		{"oversized connection", func(o *scimorganization.DirectoryGroupMappingObservation) { o.ConnectionID = strings.Repeat("a", 129) }},
		{"oversized group", func(o *scimorganization.DirectoryGroupMappingObservation) { o.GroupID = strings.Repeat("a", 129) }},
		{"oversized member", func(o *scimorganization.DirectoryGroupMappingObservation) { o.MemberID = strings.Repeat("a", 129) }},
		{"oversized actual link", func(o *scimorganization.DirectoryGroupMappingObservation) {
			o.UserID = identity.UserID(strings.Repeat("a", 129))
		}},
		{"invalid UTF-8 link", func(o *scimorganization.DirectoryGroupMappingObservation) {
			o.UserID = identity.UserID(string([]byte{0xff}))
		}},
		{"non-ASCII provider", func(o *scimorganization.DirectoryGroupMappingObservation) { o.ProviderID = "Provider.Ä" }},
		{"malformed input before scope denial", func(o *scimorganization.DirectoryGroupMappingObservation) {
			o.TenantID, o.MemberID = "Tenant.Other", "invalid member"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			o := directoryGroupMappingObservation()
			test.edit(&o)
			got, err := mapper.SelectDirectoryGroupTarget(o)
			if !errors.Is(err, scimorganization.ErrInvalidMappingInput) || got != (scimorganization.DirectoryGroupMappingTarget{}) {
				t.Fatal("malformed read-only selection was not rejected as invalid with zero output", got, err)
			}
		})
	}
	got, err := (scimorganization.DirectoryMapper{}).SelectDirectoryGroupTarget(directoryGroupMappingObservation())
	if !errors.Is(err, scimorganization.ErrInvalidMappingInput) || got != (scimorganization.DirectoryGroupMappingTarget{}) {
		t.Fatal("zero mapper selected a target", got, err)
	}
}

func TestDirectoryGroupMappingObservationLeavesExistingBatchSiblingUnchanged(t *testing.T) {
	mapper, err := scimorganization.NewDirectoryMapper(directoryConfig())
	if err != nil {
		t.Fatal(err)
	}
	before, err := mapper.MapDirectoryDelta(directoryBatch(t))
	if err != nil {
		t.Fatal(err)
	}
	o := directoryGroupMappingObservation()
	if _, err := mapper.SelectDirectoryGroupTarget(o); err != nil {
		t.Fatal(err)
	}
	o.UserID = "Other"
	if _, err := mapper.SelectDirectoryGroupTarget(o); !errors.Is(err, scimorganization.ErrMappingDenied) {
		t.Fatal("different actual link was not denied")
	}
	after, err := mapper.MapDirectoryDelta(directoryBatch(t))
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("read-only target selection changed the original SSO envelope or mapped action", err)
	}
	if len(after.Memberships) != 1 || after.Memberships[0].TeamID != organization.ID("Team.A") || after.Memberships[0].UserID != identity.UserID("User.A") {
		t.Fatal("batch sibling lost the configured local targets")
	}
}

func TestDirectoryGroupMappingObservationAndTargetProtectImplicitOutput(t *testing.T) {
	o := directoryGroupMappingObservation()
	target := scimorganization.DirectoryGroupMappingTarget{TeamID: "Team.A", UserID: "User.A"}
	for _, test := range []struct {
		name  string
		value any
	}{
		{"DirectoryGroupMappingObservation", o},
		{"DirectoryGroupMappingTarget", target},
	} {
		t.Run(test.name, func(t *testing.T) {
			want := "scimorganization." + test.name + "(redacted)"
			for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
				if fmt.Sprintf(verb, test.value) != want {
					t.Fatal("implicit formatting exposed source or target identities")
				}
			}
			if wire, err := json.Marshal(test.value); !errors.Is(err, scimorganization.ErrSensitiveSerialization) || len(wire) != 0 {
				t.Fatal("implicit JSON exposed source or target identities")
			}
			text, ok := test.value.(encoding.TextMarshaler)
			if !ok {
				t.Fatal("implicit text serialization was not protected")
			}
			if wire, err := text.MarshalText(); !errors.Is(err, scimorganization.ErrSensitiveSerialization) || len(wire) != 0 {
				t.Fatal("implicit text exposed source or target identities")
			}
			var logs bytes.Buffer
			slog.New(slog.NewJSONHandler(&logs, nil)).Info("mapping observation", "value", test.value)
			if !strings.Contains(logs.String(), want) || strings.Contains(logs.String(), "Tenant.A") || strings.Contains(logs.String(), "Team.A") || strings.Contains(logs.String(), "User.A") {
				t.Fatal("structured logging exposed source or target identities")
			}
		})
	}
}
