package scimpostgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

func TestValidateDirectoryUserInventoryBudgetUsesOnlyConfiguredLimits(t *testing.T) {
	// No pool, protocol, policy or authority owner is configured: validation
	// must remain usable before an empty or over-budget preview skips IO.
	limits := scim.Limits{SnapshotResources: 7, SnapshotBytes: 8192}
	groups := &GroupsService{native: &Service{config: func() Config { return Config{Limits: limits} }}}
	for _, test := range []struct {
		name   string
		budget scim.SnapshotBudget
		valid  bool
	}{
		{"minimum", scim.SnapshotBudget{Resources: 1, Bytes: 1}, true},
		{"configured maximum", scim.SnapshotBudget{Resources: 7, Bytes: 8192}, true},
		{"zero", scim.SnapshotBudget{}, false},
		{"zero resources", scim.SnapshotBudget{Bytes: 1}, false},
		{"zero bytes", scim.SnapshotBudget{Resources: 1}, false},
		{"resource maximum plus one", scim.SnapshotBudget{Resources: 8, Bytes: 1}, false},
		{"byte maximum plus one", scim.SnapshotBudget{Resources: 1, Bytes: 8193}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := groups.ValidateDirectoryUserInventoryBudget(test.budget)
			if test.valid {
				if err != nil {
					t.Fatal("configured budget rejected without any runtime owners", err)
				}
				return
			}
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || invalid.Field != "scim_snapshot_budget" {
				t.Fatal("invalid configured budget did not retain the native typed error", err)
			}
		})
	}
}

func TestValidateDirectoryUserInventoryBudgetRejectsUnconfiguredOwner(t *testing.T) {
	for _, groups := range []*GroupsService{nil, {}, {native: &Service{}}} {
		err := groups.ValidateDirectoryUserInventoryBudget(scim.SnapshotBudget{Resources: 1, Bytes: 1})
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) {
			t.Fatal("missing configured owner did not fail with a typed error", err)
		}
	}
	groups := &GroupsService{native: &Service{config: func() Config { return Config{} }}}
	var invalid identity.InvalidInputError
	if err := groups.ValidateDirectoryUserInventoryBudget(scim.SnapshotBudget{Resources: 1, Bytes: 1}); !errors.As(err, &invalid) || invalid.Field != "scim_snapshot_budget" {
		t.Fatal("unconfigured limits admitted a budget", err)
	}
}
