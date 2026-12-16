package scimpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

	scim "github.com/faustbrian/go-scim"
)

// This codec fixture proves native purpose and original-custody preservation.
// The integration fixture separately obtains the selector from the native DB.
func directoryUserStartCodec(t testing.TB) (*GroupsService, DirectoryUserInventoryStart) {
	t.Helper()
	owner, source := directoryUserInventoryCustodyCodec(t, time.Time{})
	source.after = ""
	return owner, DirectoryUserInventoryStart{source: source}
}

func TestDirectoryUserInventoryStartCustodyRestoresExactOriginalAndRejectsOtherPurposes(t *testing.T) {
	owner, original := directoryUserStartCodec(t)
	wire, err := owner.SealDirectoryUserInventoryStart(t.Context(), original)
	if err != nil || len(wire) == 0 || len(wire) > directoryUserInventoryCursorCiphertextBytes {
		t.Fatal("retain bounded native before-first-User custody", err)
	}
	t.Cleanup(func() { clear(wire) })
	unchanged := bytes.Clone(wire)
	t.Cleanup(func() { clear(unchanged) })
	restarted, _ := directoryUserInventoryCustodyCodec(t, owner.native.config().CredentialExpiresAt)
	restored, err := restarted.openDirectoryUserInventoryStart(t.Context(), wire)
	if err != nil || restored != original || !bytes.Equal(wire, unchanged) {
		t.Fatal("reconstructed owner changed original epoch, empty keyset, profile or admission", err)
	}
	observation, err := restored.restore(restarted.native)
	if err != nil {
		t.Fatal("restore the original observation without recapture", err)
	}
	want, err := original.restore(owner.native)
	if err != nil {
		t.Fatal(err)
	}
	gotBindings, gotErr := observation.Bindings()
	wantBindings, wantErr := want.Bindings()
	if gotErr != nil || wantErr != nil || gotBindings != wantBindings {
		t.Fatal("restoring start custody renewed the source observation", gotErr, wantErr)
	}
	if _, err := owner.openDirectoryUserInventoryPageCursor(t.Context(), wire); err == nil {
		t.Fatal("before-first-User custody became an ordinary continuation")
	}
	if _, err := owner.openDirectoryUserInventoryTerminal(t.Context(), wire); err == nil {
		t.Fatal("before-first-User custody became an exhausted User terminal")
	}
	for _, kind := range []DirectorySourcePassCursorKind{DirectorySourcePassUserCursor, DirectorySourcePassGroupCursor, DirectorySourcePassUserTerminal} {
		otherOwner, _, other := advanceCustodyOriginal(t, kind, owner.native.config().CredentialExpiresAt)
		t.Cleanup(func() { clear(other) })
		if got, err := otherOwner.openDirectoryUserInventoryStart(t.Context(), other); err == nil || got != (DirectoryUserInventoryStart{}) {
			t.Fatal("ordinary or terminal native custody became a first-page selector")
		}
	}
}

func TestDirectoryUserInventoryStartCustodyRejectsInvalidOwnerKeysetAndEnvelope(t *testing.T) {
	owner, original := directoryUserStartCodec(t)
	wire, err := owner.SealDirectoryUserInventoryStart(t.Context(), original)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(wire) })
	for _, test := range []struct {
		name   string
		change func(*Service, *Config)
	}{
		{"foreign connection", func(_ *Service, c *Config) { c.Scope.ConnectionID = "other-connection" }},
		{"foreign provider", func(_ *Service, c *Config) { c.Scope.ProviderID = "other-provider" }},
		{"foreign actor", func(_ *Service, c *Config) { c.ActorID = "other-service" }},
		{"changed connection", func(_ *Service, c *Config) { c.ConnectionVersion++ }},
		{"changed profile", func(s *Service, _ *Config) { s.profile[0]++ }},
		{"changed deletion fence", func(s *Service, _ *Config) { s.fenceSSOProviderDeletion = true }},
	} {
		t.Run(test.name, func(t *testing.T) {
			native := *owner.native
			config := native.config()
			test.change(&native, &config)
			native.config = func() Config { return config }
			if got, err := (&GroupsService{native: &native}).openDirectoryUserInventoryStart(t.Context(), wire); err == nil || got != (DirectoryUserInventoryStart{}) {
				t.Fatal("changed native owner restored an initial selector")
			}
		})
	}
	nonempty := original
	nonempty.source.after = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	if got, err := owner.SealDirectoryUserInventoryStart(t.Context(), nonempty); err == nil || got != nil {
		t.Fatal("a selected resource ID became before-first-User custody")
	}
	corrupt := bytes.Clone(wire)
	corrupt[len(corrupt)-1] ^= 1
	t.Cleanup(func() { clear(corrupt) })
	for _, invalid := range [][]byte{nil, []byte("not-an-envelope"), corrupt, wire[:len(wire)/2], make([]byte, directoryUserInventoryCursorCiphertextBytes+1)} {
		if got, err := owner.openDirectoryUserInventoryStart(t.Context(), invalid); err == nil || got != (DirectoryUserInventoryStart{}) {
			t.Fatal("invalid envelope restored a first-page selector")
		}
		page, err := owner.ReadSealedDirectoryUserInventoryStart(t.Context(), invalid, scim.SnapshotBudget{Resources: 1, Bytes: 1})
		if err == nil || !reflect.DeepEqual(page, DirectoryUserInventoryPage{}) {
			t.Fatal("invalid initial custody disclosed a page or successor")
		}
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, ctx := range []context.Context{nil, cancelled} {
		if got, err := owner.SealDirectoryUserInventoryStart(ctx, original); err == nil || got != nil {
			t.Fatal("unusable caller context retained initial custody")
		}
		if got, err := owner.openDirectoryUserInventoryStart(ctx, wire); err == nil || got != (DirectoryUserInventoryStart{}) {
			t.Fatal("unusable caller context restored initial custody")
		}
	}
}

func TestDirectoryUserInventoryStartCustodyNeverRenewsOriginalDeadline(t *testing.T) {
	owner, original := directoryUserStartCodec(t)
	original.source.admission.ValidUntil = time.Now().UTC().Add(150 * time.Millisecond)
	original.source.admission.OrganizationValidUntil = original.source.admission.ValidUntil
	wire, err := owner.SealDirectoryUserInventoryStart(t.Context(), original)
	if err != nil {
		t.Fatal("retain genuinely short-lived initial custody", err)
	}
	t.Cleanup(func() { clear(wire) })
	if got, err := owner.openDirectoryUserInventoryStart(t.Context(), wire); err != nil || got != original {
		t.Fatal("valid restoration changed original admission", err)
	}
	timer := time.NewTimer(time.Until(original.source.admission.ValidUntil) + time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	if got, err := owner.openDirectoryUserInventoryStart(t.Context(), wire); err == nil || got != (DirectoryUserInventoryStart{}) {
		t.Fatal("restoration renewed the expired initial selection")
	}
	if got, err := owner.SealDirectoryUserInventoryStart(t.Context(), original); err == nil || got != nil {
		t.Fatal("resealing renewed the expired initial selection")
	}
}

func TestDirectoryUserInventoryStartZeroDeniesAndCannotBeImplicitlyExported(t *testing.T) {
	owner, _ := directoryUserStartCodec(t)
	var zero DirectoryUserInventoryStart
	if _, err := zero.restore(owner.native); err == nil {
		t.Fatal("zero initial selector restored source authority")
	}
	if wire, err := owner.SealDirectoryUserInventoryStart(t.Context(), zero); err == nil || wire != nil {
		t.Fatal("zero initial selector produced retained custody")
	}
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		if got := fmt.Sprintf(verb, zero); got != "scimpostgres.DirectoryUserInventoryStart(redacted)" {
			t.Fatal("initial selector diagnostic disclosed source custody")
		}
	}
	if wire, err := json.Marshal(zero); err == nil || wire != nil {
		t.Fatal("initial selector exported JSON")
	}
	if wire, err := zero.MarshalText(); err == nil || wire != nil {
		t.Fatal("initial selector exported text")
	}
}
