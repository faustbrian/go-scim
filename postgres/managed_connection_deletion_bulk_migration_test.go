package scimpostgres

import (
	"context"
	"errors"
	"math"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestConnectionDeletionBulkInventoryBuildIsOnlineAndForwardOnly(t *testing.T) {
	source := ConnectionDeletionBulkInventoryMigrationSource{Version: 71}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatalf("load one independently applicable index step: %v", err)
	}
	step := history[0]
	if step.Version() != 71 || step.TransactionMode() != migrations.TransactionModeNone || step.DownSQL() != "" {
		t.Fatal("an online build must run outside a transaction and leave the index on rollback")
	}
	for _, version := range []migrations.Version{0, math.MaxInt64 + 1} {
		if _, err := (ConnectionDeletionBulkInventoryMigrationSource{Version: version}).Load(t.Context()); !errors.Is(err, ErrInvalidConfiguration) {
			t.Fatalf("invalid version %v did not fail closed: %v", version, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := source.Load(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled caller received an executable migration: %v", err)
	}
}
