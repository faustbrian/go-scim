package scimpostgres

import (
	"context"
	"testing"
)

func TestDirectorySourceEpochMigrationPreservesInstalledHistory(t *testing.T) {
	base := GroupsMigrationSource{Base: UsersMigrationSource{Base: MigrationSource{Version: 40}, Version: 41}, Version: 42}
	before, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := DirectorySourceEpochMigrationSource{Base: base, Version: 100}
	after, err := source.Load(t.Context())
	if err != nil || len(after) != len(before)+1 || after[len(before)].Version() != 100 || after[len(before)].DownSQL() != "" {
		t.Fatal("invalid forward-only source epoch history", err)
	}
	for i := range before {
		if before[i].Version() != after[i].Version() || before[i].UpSQL() != after[i].UpSQL() || before[i].DownSQL() != after[i].DownSQL() {
			t.Fatal("source epoch changed installed history")
		}
	}
	var missing *MigrationSource
	for _, invalid := range []DirectorySourceEpochMigrationSource{{}, {Base: missing, Version: 100}, {Base: base, Version: 42}, {Base: base, Version: 1 << 63}} {
		if steps, err := invalid.Load(t.Context()); err == nil || len(steps) != 0 {
			t.Fatal("invalid epoch history accepted")
		}
	}
	if _, err := source.Load(nil); err == nil {
		t.Fatal("missing declaration context accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := source.Load(ctx); err == nil {
		t.Fatal("cancelled declaration accepted")
	}
}
