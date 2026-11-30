package scimpostgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestConnectionDeletionAuditAcknowledgementMigrationForwardOnly(t *testing.T) {
	for _, version := range []migrations.Version{79, migrations.Version(math.MaxInt64)} {
		history, err := (ConnectionDeletionAuditAcknowledgementMigrationSource{Version: version}).Load(t.Context())
		if err != nil || len(history) != 1 {
			t.Fatalf("audit acknowledgement source returned %d entries: %v", len(history), err)
		}
		step := history[0]
		if step.Version() != version || step.Name() != "scim_connection_deletion_audit_acknowledgements" {
			t.Fatalf("unexpected audit acknowledgement migration identity: %d %q", step.Version(), step.Name())
		}
		if step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
			t.Fatal("audit acknowledgement expansion must be transactional and forward-only")
		}
		if !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout='5s';\nCREATE TABLE scim.connection_delete_audit_acknowledgements (") {
			t.Fatal("audit acknowledgement expansion must bound metadata lock acquisition")
		}
	}
}

func TestConnectionDeletionAuditAcknowledgementMigrationRejectsInvalidVersions(t *testing.T) {
	for _, version := range []migrations.Version{0, migrations.Version(math.MaxInt64) + 1} {
		history, err := (ConnectionDeletionAuditAcknowledgementMigrationSource{Version: version}).Load(t.Context())
		if history != nil || !errors.Is(err, ErrInvalidConfiguration) {
			t.Fatalf("invalid version %d returned history: %v", version, err)
		}
	}
}

func TestConnectionDeletionAuditAcknowledgementMigrationContext(t *testing.T) {
	source := ConnectionDeletionAuditAcknowledgementMigrationSource{Version: 79}
	if history, err := source.Load(nil); history != nil || !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatal("nil context returned audit acknowledgement history", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); history != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled context returned audit acknowledgement history", err)
	}
}
