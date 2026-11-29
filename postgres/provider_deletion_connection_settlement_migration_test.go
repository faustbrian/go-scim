package scimpostgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestSSOProviderConnectionSettlementMigrationForwardOnly(t *testing.T) {
	for _, version := range []migrations.Version{43, migrations.Version(math.MaxInt64)} {
		history, err := (SSOProviderConnectionSettlementMigrationSource{Version: version}).Load(t.Context())
		if err != nil || len(history) != 1 {
			t.Fatalf("settlement source returned %d entries: %v", len(history), err)
		}
		step := history[0]
		if step.Version() != version || step.Name() != "scim_sso_provider_connection_settlement" {
			t.Fatalf("unexpected settlement identity: %d %q", step.Version(), step.Name())
		}
		if step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
			t.Fatal("settlement history is not transactional and forward-only")
		}
		if !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout='2s';\nSET LOCAL statement_timeout='5s';") {
			t.Fatal("settlement installation does not bound its metadata locks and work")
		}
	}
}

func TestSSOProviderConnectionSettlementMigrationRejectsInvalidVersions(t *testing.T) {
	for _, version := range []migrations.Version{0, migrations.Version(math.MaxInt64) + 1} {
		history, err := (SSOProviderConnectionSettlementMigrationSource{Version: version}).Load(t.Context())
		if history != nil || !errors.Is(err, ErrInvalidConfiguration) {
			t.Fatalf("invalid version %d returned history: %v", version, err)
		}
	}
}

func TestSSOProviderConnectionSettlementMigrationContext(t *testing.T) {
	source := SSOProviderConnectionSettlementMigrationSource{Version: 43}
	if history, err := source.Load(nil); history != nil || !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatal("nil context returned settlement history", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); history != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled context returned settlement history", err)
	}
}
