package scimpostgres

import (
	"context"
	"errors"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestConnectionDeletionVerifierMigrationDeclaresSeparateForwardSteps(t *testing.T) {
	ctx := context.Background()
	source := ConnectionDeletionVerifierDispositionMigrationSource{Version: 83, ValidationVersion: 84}
	steps, err := source.Load(ctx)
	if err != nil || len(steps) != 2 {
		t.Fatal("expected independent expansion and validation", err)
	}
	if steps[0].Version() != 83 || steps[1].Version() != 84 || steps[0].DownSQL() != "" || steps[1].DownSQL() != "" {
		t.Fatal("expected ordered steps with application rollback preserving retained history")
	}
	for _, v := range []migrations.Version{0, 82, 83} {
		if steps, err := (ConnectionDeletionVerifierDispositionMigrationSource{Version: 83, ValidationVersion: v}).Load(ctx); !errors.Is(err, ErrInvalidConfiguration) || len(steps) != 0 {
			t.Fatal("invalid validation version must not declare partial history", err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if steps, err := source.Load(canceled); !errors.Is(err, context.Canceled) || len(steps) != 0 {
		t.Fatal("canceled load must not declare partial history", err)
	}
}
