package scimpostgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestManagedConnectionStandalonePreparationCutoverRetainsPublishedBytes(t *testing.T) {
	history, err := (ManagedConnectionStandalonePreparationCutoverMigrationSource{Version: 99}).Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal("load the published native cutover", err)
	}
	step := history[0]
	if step.Name() != "scim_managed_connection_standalone_preparation_cutover" ||
		step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
		t.Fatal("changed the published cutover identity or transaction policy")
	}
	// Frozen from 76715ff: changing a predecessor must not rewrite installed
	// migration history, including its embedded connection-guard SQL.
	if got := fmt.Sprintf("%x", sha256.Sum256([]byte(step.UpSQL()))); got != "dc497151d826041f464fc2eb7aaf1a69922bb1b37507e95b784803b3e6dfeb2e" {
		t.Fatal("changed the published cutover SQL bytes", got)
	}
	if got := step.Checksum().String(); got != "sha256:506ba068fab7bed0223142195b6660f69b0254935ca080a31c112a89e2517398" {
		t.Fatal("changed the published cutover migration checksum", got)
	}
}

func TestManagedConnectionStandalonePreparationCutoverCompatibleSourceIsDistinctAndStable(t *testing.T) {
	for _, version := range []migrations.Version{1, 5204, migrations.Version(math.MaxInt64)} {
		source := ManagedConnectionStandalonePreparationCutoverCompatibleMigrationSource{Version: version}
		history, err := source.Load(t.Context())
		if err != nil || len(history) != 1 {
			t.Fatal("load one detached compatible cutover", err)
		}
		step := history[0]
		if step.Version() != version || step.Name() != "scim_managed_connection_standalone_preparation_cutover_compatible" ||
			step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
			t.Fatal("compatible cutover must have its own forward-only migration identity")
		}
		again, err := source.Load(t.Context())
		if err != nil || len(again) != 1 || again[0] != step {
			t.Fatal("loading the compatible cutover changed its declaration", err)
		}
		if version == 5204 && step.Checksum().String() != "sha256:05ab85f7ceefb0df257bec6279a4c342657cda2e6c4b2b49d11d9f61cb2aa27c" {
			t.Fatal("changed the compatible cutover migration checksum", step.Checksum())
		}
		legacy, err := (ManagedConnectionStandalonePreparationCutoverMigrationSource{Version: version}).Load(t.Context())
		if err != nil || step.Checksum() == legacy[0].Checksum() {
			t.Fatal("compatible cutover reused the published migration identity", err)
		}
		const effects = "CREATE FUNCTION scim.require_proven_standalone_preparation()"
		_, originalEffects, originalFound := strings.Cut(legacy[0].UpSQL(), effects)
		_, compatibleEffects, compatibleFound := strings.Cut(step.UpSQL(), effects)
		if !originalFound || !compatibleFound || originalEffects != compatibleEffects {
			t.Fatal("compatible prerequisite changed the installed cutover effects")
		}
	}
}

func TestManagedConnectionStandalonePreparationCutoverCompatibleSourceRejectsInvalidInput(t *testing.T) {
	for _, version := range []migrations.Version{0, migrations.Version(math.MaxInt64) + 1} {
		history, err := (ManagedConnectionStandalonePreparationCutoverCompatibleMigrationSource{Version: version}).Load(t.Context())
		if history != nil || !errors.Is(err, ErrInvalidConfiguration) {
			t.Fatal("invalid version returned compatible cutover history", err)
		}
	}
	source := ManagedConnectionStandalonePreparationCutoverCompatibleMigrationSource{Version: 5204}
	if history, err := source.Load(nil); history != nil || !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatal("nil context returned compatible cutover history", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); history != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled load returned compatible cutover history", err)
	}
}
