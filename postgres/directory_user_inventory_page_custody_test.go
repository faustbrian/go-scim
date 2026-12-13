package scimpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// This fixture proves the real envelope's restart custody, not database
// admission or permission. The integration tests obtain actual native pages.
func directoryUserInventoryCustodyCodec(t testing.TB, expires time.Time) (*GroupsService, DirectoryUserInventoryPageCursor) {
	t.Helper()
	groups, source := directorySourceTestObservation()
	c := groups.native.config()
	if !expires.IsZero() {
		c.CredentialExpiresAt = expires
	}
	c.ActiveEnvelopeKeyID, c.MaximumDuration = "inventory-custody", time.Second
	groups.native.config = func() Config { return c }
	groups.native.profile = sha256.Sum256([]byte("directory-user-inventory-custody-test-profile"))
	keys, err := keyring.New(map[string][]byte{"inventory-custody": bytes.Repeat([]byte{96}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	groups.native.crypto, err = envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := groups.native.captureAdmission(t.Context(), source.admission)
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	return groups, DirectoryUserInventoryPageCursor{profile: groups.native.profile, admission: snapshot,
		epoch: DirectorySourceEpoch{Scope: c.Scope, ConnectionVersion: 1, Revision: 7}, after: string(id)}
}

func TestDirectoryUserInventoryPageCustodyPreservesExactOriginalAcrossProcessRestart(t *testing.T) {
	const child = "SCIM_USER_INVENTORY_CUSTODY_CHILD"
	if os.Getenv(child) == "1" {
		var input struct {
			Retained []byte
			Expires  time.Time
		}
		if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
			t.Fatal(err)
		}
		owner, _ := directoryUserInventoryCustodyCodec(t, input.Expires)
		cursor, err := owner.openDirectoryUserInventoryPageCursor(t.Context(), input.Retained)
		if err != nil {
			t.Fatal("fresh process could not restore retained native continuation", err)
		}
		fmt.Printf("inventory-custody:%x\n", directoryUserInventoryCustodyDigest(t, cursor))
		return
	}
	owner, original := directoryUserInventoryCustodyCodec(t, time.Time{})
	retained, err := owner.SealDirectoryUserInventoryPageCursor(t.Context(), original)
	if err != nil || len(retained) == 0 {
		t.Fatal("explicit server retention", err)
	}
	for _, private := range []string{original.after, original.epoch.Scope.ProviderID, original.epoch.Scope.ConnectionID} {
		if bytes.Contains(retained, []byte(private)) {
			t.Fatal("continuation retained plaintext source identity")
		}
	}
	input, err := json.Marshal(struct {
		Retained []byte
		Expires  time.Time
	}{retained, owner.native.config().CredentialExpiresAt})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(input)
	command := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDirectoryUserInventoryPageCustodyPreservesExactOriginalAcrossProcessRestart$")
	command.Env = append(os.Environ(), child+"=1")
	command.Stdin = bytes.NewReader(input)
	output, err := command.CombinedOutput()
	want := fmt.Sprintf("inventory-custody:%x\n", directoryUserInventoryCustodyDigest(t, original))
	if err != nil || !bytes.Contains(output, []byte(want)) {
		t.Fatal("a separate process did not recover exact original epoch, keyset and authority", err, string(output))
	}
}

func directoryUserInventoryCustodyDigest(t testing.TB, c DirectoryUserInventoryPageCursor) [32]byte {
	t.Helper()
	wire, err := json.Marshal(struct {
		Profile   [32]byte
		Fence     bool
		Scope     scim.Scope
		Version   uint64
		Revision  uint64
		Admission admissionSnapshot
		After     string
	}{c.profile, c.providerDeletionFence, c.epoch.Scope, c.epoch.ConnectionVersion, c.epoch.Revision, c.admission, c.after})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	return sha256.Sum256(wire)
}

func TestDirectoryUserInventoryPageCustodyRejectsForeignOwnersCorruptionAndExpiry(t *testing.T) {
	owner, original := directoryUserInventoryCustodyCodec(t, time.Time{})
	retained, err := owner.SealDirectoryUserInventoryPageCursor(t.Context(), original)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		change func(*Service, *Config)
	}{
		{"foreign provider", func(_ *Service, c *Config) { c.Scope.ProviderID = "other-provider" }},
		{"foreign connection", func(_ *Service, c *Config) { c.Scope.ConnectionID = "other-connection" }},
		{"foreign principal", func(_ *Service, c *Config) { c.ActorID = "other-service" }},
		{"changed connection epoch", func(_ *Service, c *Config) { c.ConnectionVersion++ }},
		{"changed profile", func(s *Service, _ *Config) { s.profile[0]++ }},
		{"changed provider fence", func(s *Service, _ *Config) { s.fenceSSOProviderDeletion = true }},
	} {
		t.Run(test.name, func(t *testing.T) {
			foreign := *owner.native
			c := foreign.config()
			test.change(&foreign, &c)
			foreign.config = func() Config { return c }
			if result, err := (&GroupsService{native: &foreign}).openDirectoryUserInventoryPageCursor(t.Context(), retained); err == nil || result != (DirectoryUserInventoryPageCursor{}) {
				t.Fatal("foreign configured owner restored source custody", err)
			}
		})
	}
	corrupt := bytes.Clone(retained)
	corrupt[len(corrupt)-1] ^= 1
	for _, wire := range [][]byte{nil, []byte("not-an-envelope"), retained[:len(retained)/2], corrupt, make([]byte, directoryUserInventoryCursorCiphertextBytes+1)} {
		if result, err := owner.openDirectoryUserInventoryPageCursor(t.Context(), wire); err == nil || result != (DirectoryUserInventoryPageCursor{}) {
			t.Fatal("invalid retained bytes restored source custody", err)
		}
		page, err := owner.ContinueSealedDirectoryUserInventoryPage(t.Context(), wire, scim.SnapshotBudget{Resources: 1, Bytes: 1})
		if err == nil || !reflect.DeepEqual(page, DirectoryUserInventoryPage{}) {
			t.Fatal("invalid retained bytes disclosed a page or successor", err)
		}
	}
	expired := original
	expired.admission.ValidUntil = time.Now().Add(-time.Second)
	if wire, err := owner.SealDirectoryUserInventoryPageCursor(t.Context(), expired); err == nil || wire != nil {
		t.Fatal("retention renewed expired original authority", err)
	}
	// Retain a genuinely short-lived original, then cross its existing deadline.
	ending := original
	ending.admission.ValidUntil = time.Now().Add(25 * time.Millisecond)
	ending.admission.OrganizationValidUntil = ending.admission.ValidUntil
	endingWire, err := owner.SealDirectoryUserInventoryPageCursor(t.Context(), ending)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-time.After(time.Until(ending.admission.ValidUntil) + time.Millisecond):
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	if result, err := owner.openDirectoryUserInventoryPageCursor(t.Context(), endingWire); err == nil || result != (DirectoryUserInventoryPageCursor{}) {
		t.Fatal("durable retention extended original authority after its deadline", err)
	}
}

func TestDirectoryUserInventoryPageCustodyRejectsAbsentOwnerAndCancelledContext(t *testing.T) {
	owner, original := directoryUserInventoryCustodyCodec(t, time.Time{})
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, test := range []struct {
		owner  *GroupsService
		ctx    context.Context
		cursor DirectoryUserInventoryPageCursor
	}{{nil, t.Context(), original}, {&GroupsService{}, t.Context(), original}, {owner, nil, original}, {owner, cancelled, original}, {owner, t.Context(), DirectoryUserInventoryPageCursor{}}} {
		if wire, err := test.owner.SealDirectoryUserInventoryPageCursor(test.ctx, test.cursor); err == nil || wire != nil {
			t.Fatal("unusable owner or source acquired retained custody", err)
		}
	}
	if _, err := original.MarshalJSON(); err == nil {
		t.Fatal("explicit sealed retention weakened generic cursor opacity")
	}
	if _, err := original.MarshalText(); err == nil {
		t.Fatal("explicit sealed retention weakened text cursor opacity")
	}
	if got := fmt.Sprintf("%#v", original); got != "scimpostgres.DirectoryUserInventoryPageCursor(redacted)" {
		t.Fatal("generic cursor formatting disclosed durable bytes")
	}
}
