package scim_test

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-scim"
)

func requireSCIMError(t *testing.T, err error, status int, scimType, what string) {
	t.Helper()
	var typed *scim.Error
	if !errors.As(err, &typed) || typed.StatusCode() != status || typed.SCIMType() != scimType {
		t.Fatal(what, err)
	}
}

// TestNewGroupsServiceRefusesMissingOwnersAndMemberBounds refuses absent
// store or mapper owners and a member bound outside 0..DefaultGroupMembers.
func TestNewGroupsServiceRefusesMissingOwnersAndMemberBounds(t *testing.T) {
	var base scim.GroupsConfig
	newGroupFixture(t, func(c *scim.GroupsConfig) { base = *c })
	for name, change := range map[string]func(*scim.GroupsConfig){
		"nil store":             func(c *scim.GroupsConfig) { c.Store = nil },
		"nil mapper":            func(c *scim.GroupsConfig) { c.Mapper = nil },
		"negative member bound": func(c *scim.GroupsConfig) { c.GroupMembers = -1 },
		"member bound too high": func(c *scim.GroupsConfig) { c.GroupMembers = scim.DefaultGroupMembers + 1 },
	} {
		c := base
		change(&c)
		service, err := scim.NewGroupsService(c)
		if service != nil {
			t.Fatal("an invalid Groups configuration constructed", name)
		}
		requireSCIMError(t, err, 400, "invalidValue", "an invalid Groups configuration was misclassified: "+name)
	}
	_, err := (*scim.GroupsService)(nil).Execute(context.Background(), scim.Request{Operation: scim.GroupList})
	requireSCIMError(t, err, 503, "", "a nil Groups service did not answer 503")
}

// TestParseGroupFilterAndPatchRefuseInvalidSelections refuses invalid limits,
// an extension that claims the core Group schema and a malformed patch body,
// and parses valid input.
func TestParseGroupFilterAndPatchRefuseInvalidSelections(t *testing.T) {
	limits := scim.DefaultLimits()
	if _, err := scim.ParseGroupFilter(`displayName eq "Engineering"`, nil, limits); err != nil {
		t.Fatal("a valid Group filter was refused", err)
	}
	if _, err := scim.ParseGroupPatch([]byte(patchBody(`{"op":"replace","path":"displayName","value":"Platform"}`)), nil, limits); err != nil {
		t.Fatal("a valid Group patch was refused", err)
	}
	bad := limits
	bad.PageDefault = 0
	claim := []scim.Schema{{ID: "urn:ietf:params:scim:schemas:core:2.0:group", Name: "Shadow", Attributes: []scim.Attribute{{Name: "note", Type: "string", Mutability: "readWrite", Returned: "default", Uniqueness: "none"}}}}
	for name, tc := range map[string]struct {
		limits     scim.Limits
		extensions []scim.Schema
	}{"invalid limits": {bad, nil}, "extension claims Group": {limits, claim}} {
		_, err := scim.ParseGroupFilter(`displayName pr`, tc.extensions, tc.limits)
		requireSCIMError(t, err, 400, "invalidFilter", "a Group filter selection was admitted: "+name)
		_, err = scim.ParseGroupPatch([]byte(patchBody(`{"op":"remove","path":"displayName"}`)), tc.extensions, tc.limits)
		requireSCIMError(t, err, 400, "invalidValue", "a Group patch selection was admitted: "+name)
	}
	// Positive control: the same schema under a non-colliding ID is
	// admitted, so the claim row's refusal is the core Group collision.
	control := []scim.Schema{claim[0]}
	control[0].ID = "urn:example:scim:groups:note"
	if _, err := scim.ParseGroupFilter(`displayName pr`, control, limits); err != nil {
		t.Fatal("a non-colliding Group extension was refused by the filter parser", err)
	}
	if _, err := scim.ParseGroupPatch([]byte(patchBody(`{"op":"remove","path":"displayName"}`)), control, limits); err != nil {
		t.Fatal("a non-colliding Group extension was refused by the patch parser", err)
	}
	_, err := scim.ParseGroupPatch([]byte(`{"Operations":`), nil, limits)
	requireSCIMError(t, err, 400, "invalidSyntax", "a malformed Group patch body was admitted")
}
