package scimorganization_test

import (
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	scimorganization "github.com/faustbrian/go-scim/organization"
)

func directoryUserMappingObservation() scimorganization.DirectoryUserMappingObservation {
	c := directoryUserConfig()
	return scimorganization.DirectoryUserMappingObservation{
		TenantID: c.TenantID, OrganizationID: c.OrganizationID, ProviderID: c.ProviderID,
		ConnectionID: c.ConnectionID, MappingVersion: c.MappingVersion,
		ResourceID: c.Members[0].MemberID, UserID: c.Members[0].UserID,
	}
}

func TestDirectoryUserMappingObservationSelectsExactSnapshottedLink(t *testing.T) {
	c := directoryUserConfig()
	mapper, err := scimorganization.NewDirectoryUserMapper(c)
	if err != nil {
		t.Fatal(err)
	}
	observation := directoryUserMappingObservation()
	c.ConnectionID = "changed"
	c.Members[0].UserID = "changed"
	want := scimorganization.DirectoryUserMappingTarget{UserID: observation.UserID}
	got, err := mapper.SelectDirectoryUserTarget(observation)
	if err != nil || got != want {
		t.Fatal("exact discovered resource and actual local link did not select the immutable target", err)
	}
	got.UserID = "changed"
	again, err := mapper.SelectDirectoryUserTarget(observation)
	if err != nil || again != want {
		t.Fatal("returned target mutated the policy", err)
	}
	before, err := mapper.MapDirectoryUserDelta(directoryUserBatch(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mapper.SelectDirectoryUserTarget(observation); err != nil {
		t.Fatal(err)
	}
	after, err := mapper.MapDirectoryUserDelta(directoryUserBatch(t))
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("read-only selection changed the original User action or source envelope", err)
	}
}

func TestDirectoryUserMappingObservationDeniesDifferentPartitionVersionAndLink(t *testing.T) {
	mapper, err := scimorganization.NewDirectoryUserMapper(directoryUserConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		edit func(*scimorganization.DirectoryUserMappingObservation)
	}{
		{"tenant", func(o *scimorganization.DirectoryUserMappingObservation) { o.TenantID = "Tenant.Other" }},
		{"organization", func(o *scimorganization.DirectoryUserMappingObservation) { o.OrganizationID = "Org.Other" }},
		{"provider", func(o *scimorganization.DirectoryUserMappingObservation) { o.ProviderID = "Provider.Other" }},
		{"connection", func(o *scimorganization.DirectoryUserMappingObservation) { o.ConnectionID = "Connection.Other" }},
		{"version", func(o *scimorganization.DirectoryUserMappingObservation) { o.MappingVersion++ }},
		{"resource case", func(o *scimorganization.DirectoryUserMappingObservation) {
			o.ResourceID = strings.ToLower(o.ResourceID)
		}},
		{"unknown resource", func(o *scimorganization.DirectoryUserMappingObservation) { o.ResourceID = "unmapped" }},
		{"user case", func(o *scimorganization.DirectoryUserMappingObservation) {
			o.UserID = identity.UserID(strings.ToLower(string(o.UserID)))
		}},
		{"different local link", func(o *scimorganization.DirectoryUserMappingObservation) { o.UserID = "User.Other" }},
		{"resource ID is not a local link", func(o *scimorganization.DirectoryUserMappingObservation) { o.UserID = identity.UserID(o.ResourceID) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			o := directoryUserMappingObservation()
			test.edit(&o)
			got, err := mapper.SelectDirectoryUserTarget(o)
			if !errors.Is(err, scimorganization.ErrMappingDenied) || got != (scimorganization.DirectoryUserMappingTarget{}) {
				t.Fatal("different scope, source or actual User link selected a target", err)
			}
		})
	}
}

func TestDirectoryUserMappingObservationDoesNotSelectAnAdmissionAction(t *testing.T) {
	c := directoryUserConfig()
	c.AllowAdmission = false
	mapper, err := scimorganization.NewDirectoryUserMapper(c)
	if err != nil {
		t.Fatal(err)
	}
	if target, err := mapper.SelectDirectoryUserTarget(directoryUserMappingObservation()); err != nil || target.UserID != c.Members[0].UserID {
		t.Fatal("read-only selection required an unselected admission action", err)
	}
	batch := directoryUserBatch(t)
	batch.Deltas = batch.Deltas[:1]
	if mapped, err := mapper.MapDirectoryUserDelta(batch); !errors.Is(err, scimorganization.ErrMappingDenied) || !reflect.DeepEqual(mapped, scimorganization.DirectoryUserBatch{}) {
		t.Fatal("read-only selection enabled admission", err)
	}
}

func TestDirectoryUserMappingObservationRejectsInvalidInputAndZeroPolicy(t *testing.T) {
	mapper, err := scimorganization.NewDirectoryUserMapper(directoryUserConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		edit func(*scimorganization.DirectoryUserMappingObservation)
	}{
		{"zero", func(o *scimorganization.DirectoryUserMappingObservation) {
			*o = scimorganization.DirectoryUserMappingObservation{}
		}},
		{"tenant", func(o *scimorganization.DirectoryUserMappingObservation) { o.TenantID = "" }},
		{"organization", func(o *scimorganization.DirectoryUserMappingObservation) { o.OrganizationID = "" }},
		{"provider", func(o *scimorganization.DirectoryUserMappingObservation) { o.ProviderID = "" }},
		{"non-ASCII provider", func(o *scimorganization.DirectoryUserMappingObservation) { o.ProviderID = "Provider.Ä" }},
		{"connection", func(o *scimorganization.DirectoryUserMappingObservation) { o.ConnectionID = "" }},
		{"version", func(o *scimorganization.DirectoryUserMappingObservation) { o.MappingVersion = 0 }},
		{"resource", func(o *scimorganization.DirectoryUserMappingObservation) { o.ResourceID = "" }},
		{"user", func(o *scimorganization.DirectoryUserMappingObservation) { o.UserID = "" }},
		{"oversized resource", func(o *scimorganization.DirectoryUserMappingObservation) { o.ResourceID = strings.Repeat("a", 129) }},
		{"invalid UTF-8", func(o *scimorganization.DirectoryUserMappingObservation) { o.ResourceID = string([]byte{0xff}) }},
		{"control user", func(o *scimorganization.DirectoryUserMappingObservation) { o.UserID = "User\x7f" }},
		{"whitespace before scope denial", func(o *scimorganization.DirectoryUserMappingObservation) {
			o.TenantID, o.ResourceID = "Other", " invalid"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			o := directoryUserMappingObservation()
			test.edit(&o)
			got, err := mapper.SelectDirectoryUserTarget(o)
			if !errors.Is(err, scimorganization.ErrInvalidMappingInput) || got != (scimorganization.DirectoryUserMappingTarget{}) {
				t.Fatal("malformed observation was not rejected with zero output", err)
			}
		})
	}
	got, err := (scimorganization.DirectoryUserMapper{}).SelectDirectoryUserTarget(directoryUserMappingObservation())
	if !errors.Is(err, scimorganization.ErrInvalidMappingInput) || got != (scimorganization.DirectoryUserMappingTarget{}) {
		t.Fatal("zero policy selected a target", err)
	}
}

func TestDirectoryUserMappingObservationProtectsImplicitOutput(t *testing.T) {
	for _, test := range []struct {
		name  string
		value any
	}{
		{"DirectoryUserMappingObservation", directoryUserMappingObservation()},
		{"DirectoryUserMappingTarget", scimorganization.DirectoryUserMappingTarget{UserID: "User.A"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			want := "scimorganization." + test.name + "(redacted)"
			for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
				if fmt.Sprintf(verb, test.value) != want {
					t.Fatal("implicit formatting exposed source or target identities")
				}
			}
			if wire, err := json.Marshal(test.value); len(wire) != 0 || !errors.Is(err, scimorganization.ErrSensitiveSerialization) {
				t.Fatal("implicit JSON exposed source or target identities")
			}
			if wire, err := test.value.(encoding.TextMarshaler).MarshalText(); len(wire) != 0 || !errors.Is(err, scimorganization.ErrSensitiveSerialization) {
				t.Fatal("implicit text exposed source or target identities")
			}
			if test.value.(slog.LogValuer).LogValue().String() != want {
				t.Fatal("implicit structured logging exposed source or target identities")
			}
		})
	}
}

func ExampleDirectoryUserMapper_SelectDirectoryUserTarget() {
	mapper, err := scimorganization.NewDirectoryUserMapper(scimorganization.DirectoryUserMappingConfig{
		TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ConnectionID: "connection", MappingVersion: 1,
		Members:         []scimorganization.DirectoryMemberUserMapping{{MemberID: "source-user", UserID: "local-user"}},
		AllowWithdrawal: true,
	})
	if err != nil {
		panic(err)
	}
	// Obtain this link from an independently authorized native source read.
	target, err := mapper.SelectDirectoryUserTarget(scimorganization.DirectoryUserMappingObservation{
		TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ConnectionID: "connection", MappingVersion: 1,
		ResourceID: "source-user", UserID: "local-user",
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(target.UserID)
	// Output: local-user
}
