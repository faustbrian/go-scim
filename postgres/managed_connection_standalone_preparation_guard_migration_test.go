package scimpostgres

import (
	"context"
	"errors"
	"math"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestManagedConnectionStandalonePreparationGuardMigrationIsDeterministicAndForwardOnly(t *testing.T) {
	for _, version := range []migrations.Version{1, 97, migrations.Version(math.MaxInt64)} {
		source := ManagedConnectionStandalonePreparationGuardMigrationSource{Version: version}
		history, err := source.Load(t.Context())
		if err != nil || len(history) != 1 {
			t.Fatal("expected one independent preparation admission guard", err)
		}
		step := history[0]
		if step.Version() != version || step.Name() != "scim_managed_connection_standalone_preparation_guard" ||
			step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
			t.Fatal("preparation guard must be transactional and survive application rollback")
		}
		again, err := source.Load(t.Context())
		if err != nil || len(again) != 1 || again[0] != step {
			t.Fatal("loading the selected guard changed its declaration", err)
		}
	}
}

func TestManagedConnectionStandalonePreparationGuardMigrationRejectsInvalidInput(t *testing.T) {
	for _, version := range []migrations.Version{0, migrations.Version(math.MaxInt64) + 1} {
		history, err := (ManagedConnectionStandalonePreparationGuardMigrationSource{Version: version}).Load(t.Context())
		if history != nil || !errors.Is(err, ErrInvalidConfiguration) {
			t.Fatalf("invalid version %d returned preparation guard history: %v", version, err)
		}
	}
	source := ManagedConnectionStandalonePreparationGuardMigrationSource{Version: 97}
	if history, err := source.Load(nil); history != nil || !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatal("nil context returned preparation guard history", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); history != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled load returned preparation guard history", err)
	}
}
