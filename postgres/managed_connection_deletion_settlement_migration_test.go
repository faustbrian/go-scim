package scimpostgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestConnectionDeletionSettlementMigrationOrderedForwardPhases(t *testing.T) {
	for _, first := range []migrations.Version{91, migrations.Version(math.MaxInt64) - 3} {
		source := ConnectionDeletionSettlementMigrationSource{
			Version: first, CommandIndexVersion: first + 1, EventIndexVersion: first + 2, ValidationVersion: first + 3,
		}
		steps, err := source.Load(t.Context())
		if err != nil || len(steps) != 4 {
			t.Fatalf("expected expansion, two concurrent indexes and activation: %v", err)
		}
		again, err := source.Load(t.Context())
		if err != nil || len(again) != len(steps) {
			t.Fatal("repeat declaration failed", err)
		}
		names := []string{"scim_connection_delete_settlement", "scim_connection_delete_settlement_command_index", "scim_connection_delete_settlement_event_index", "scim_connection_delete_settlement_validate"}
		for i, step := range steps {
			mode := migrations.TransactionModeDefault
			if i == 1 || i == 2 {
				mode = migrations.TransactionModeNone
				if !strings.HasPrefix(step.UpSQL(), "CREATE UNIQUE INDEX CONCURRENTLY ") {
					t.Fatal("terminal identities must be indexed outside the expansion transaction")
				}
			} else if !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout='5s';") {
				t.Fatal("transactional settlement phase must bound metadata lock acquisition")
			}
			if step.Version() != first+migrations.Version(i) || step.Name() != names[i] || step.TransactionMode() != mode || step.DownSQL() != "" {
				t.Fatalf("unexpected phase %d: %d %q %v", i, step.Version(), step.Name(), step.TransactionMode())
			}
			if step.UpSQL() == "" || step.UpSQL() != again[i].UpSQL() || step.Checksum() != again[i].Checksum() {
				t.Fatal("migration declaration is not deterministic")
			}
		}
	}
}

func TestConnectionDeletionSettlementMigrationRejectsInvalidOrder(t *testing.T) {
	for _, source := range []ConnectionDeletionSettlementMigrationSource{
		{},
		{Version: 0, CommandIndexVersion: 92, EventIndexVersion: 93, ValidationVersion: 94},
		{Version: 91, CommandIndexVersion: 91, EventIndexVersion: 93, ValidationVersion: 94},
		{Version: 91, CommandIndexVersion: 90, EventIndexVersion: 93, ValidationVersion: 94},
		{Version: 91, CommandIndexVersion: 92, EventIndexVersion: 92, ValidationVersion: 94},
		{Version: 91, CommandIndexVersion: 92, EventIndexVersion: 93, ValidationVersion: 93},
		{Version: 91, CommandIndexVersion: 92, EventIndexVersion: 93, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		if steps, err := source.Load(t.Context()); steps != nil || !errors.Is(err, ErrInvalidConfiguration) {
			t.Fatal("invalid order returned partial settlement history", source, err)
		}
	}
}

func TestConnectionDeletionSettlementMigrationContext(t *testing.T) {
	source := ConnectionDeletionSettlementMigrationSource{Version: 91, CommandIndexVersion: 92, EventIndexVersion: 93, ValidationVersion: 94}
	if steps, err := source.Load(nil); steps != nil || !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatal("nil context returned settlement history", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if steps, err := source.Load(ctx); steps != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled context returned settlement history", err)
	}
}
