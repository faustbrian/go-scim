package scimpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"reflect"
	"testing"
	"time"

	scim "github.com/faustbrian/go-scim"
)

func directoryGroupInventoryCustodyCodec(t testing.TB) (*GroupsService, DirectoryGroupInventoryPageCursor) {
	t.Helper()
	owner, source := directoryUserInventoryCustodyCodec(t, time.Time{})
	owner.native.profile = sha256.Sum256([]byte("directory-group-inventory-custody-test-profile"))
	source.profile = owner.native.profile
	return owner, DirectoryGroupInventoryPageCursor{source: source}
}

func TestDirectoryGroupInventoryPageCustodyPreservesExactOriginalAndSeparatePurpose(t *testing.T) {
	owner, original := directoryGroupInventoryCustodyCodec(t)
	retained, err := owner.SealDirectoryGroupInventoryPageCursor(t.Context(), original)
	if err != nil || len(retained) == 0 {
		t.Fatal("explicit Group retention", err)
	}
	restored, err := owner.openDirectoryGroupInventoryPageCursor(t.Context(), retained)
	if err != nil || restored != original {
		t.Fatal("retention changed Group profile, epoch, keyset or original admission", err)
	}
	for _, private := range []string{original.source.after, original.source.epoch.Scope.ProviderID, original.source.epoch.Scope.ConnectionID} {
		if bytes.Contains(retained, []byte(private)) {
			t.Fatal("retention disclosed plaintext source identity")
		}
	}
	if cursor, err := owner.openDirectoryUserInventoryPageCursor(t.Context(), retained); err == nil || cursor != (DirectoryUserInventoryPageCursor{}) {
		t.Fatal("Group custody selected a User continuation", err)
	}
	userRetained, err := owner.SealDirectoryUserInventoryPageCursor(t.Context(), original.source)
	if err != nil {
		t.Fatal(err)
	}
	if cursor, err := owner.openDirectoryGroupInventoryPageCursor(t.Context(), userRetained); err == nil || cursor != (DirectoryGroupInventoryPageCursor{}) {
		t.Fatal("User custody selected a Group continuation", err)
	}
	if _, err := original.MarshalJSON(); err == nil {
		t.Fatal("sealed retention weakened generic cursor opacity")
	}
	if _, err := original.MarshalText(); err == nil {
		t.Fatal("sealed retention weakened text cursor opacity")
	}
	if got := fmt.Sprintf("%#v", original); got != "scimpostgres.DirectoryGroupInventoryPageCursor(redacted)" {
		t.Fatal("generic cursor formatting disclosed source custody")
	}
}

func TestDirectoryGroupInventoryPageCustodyRejectsForeignOwnersCorruptionAndExpiry(t *testing.T) {
	owner, original := directoryGroupInventoryCustodyCodec(t)
	retained, err := owner.SealDirectoryGroupInventoryPageCursor(t.Context(), original)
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
		{"changed connection version", func(_ *Service, c *Config) { c.ConnectionVersion++ }},
		{"changed profile", func(s *Service, _ *Config) { s.profile[0]++ }},
		{"changed provider fence", func(s *Service, _ *Config) { s.fenceSSOProviderDeletion = true }},
	} {
		t.Run(test.name, func(t *testing.T) {
			foreign := *owner.native
			config := foreign.config()
			test.change(&foreign, &config)
			foreign.config = func() Config { return config }
			if result, err := (&GroupsService{native: &foreign}).openDirectoryGroupInventoryPageCursor(t.Context(), retained); err == nil || result != (DirectoryGroupInventoryPageCursor{}) {
				t.Fatal("foreign owner restored Group custody", err)
			}
		})
	}
	corrupt := bytes.Clone(retained)
	corrupt[len(corrupt)-1] ^= 1
	for _, wire := range [][]byte{nil, []byte("not-an-envelope"), retained[:len(retained)/2], corrupt, make([]byte, directoryGroupInventoryCursorCiphertextBytes+1)} {
		if result, err := owner.openDirectoryGroupInventoryPageCursor(t.Context(), wire); err == nil || result != (DirectoryGroupInventoryPageCursor{}) {
			t.Fatal("invalid bytes restored Group custody", err)
		}
		page, err := owner.ContinueSealedDirectoryGroupInventoryPage(t.Context(), wire, scim.SnapshotBudget{Resources: 1, Bytes: 1})
		if err == nil || !reflect.DeepEqual(page, DirectoryGroupInventoryPage{}) {
			t.Fatal("invalid bytes disclosed a Group page or successor", err)
		}
	}
	expired := original
	expired.source.admission.ValidUntil = time.Now().Add(-time.Second)
	if wire, err := owner.SealDirectoryGroupInventoryPageCursor(t.Context(), expired); err == nil || wire != nil {
		t.Fatal("retention renewed expired original authority", err)
	}
	ending := original
	ending.source.admission.ValidUntil = time.Now().Add(50 * time.Millisecond)
	ending.source.admission.OrganizationValidUntil = ending.source.admission.ValidUntil
	endingWire, err := owner.SealDirectoryGroupInventoryPageCursor(t.Context(), ending)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-time.After(time.Until(ending.source.admission.ValidUntil) + time.Millisecond):
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	if page, err := owner.ContinueSealedDirectoryGroupInventoryPage(t.Context(), endingWire, scim.SnapshotBudget{Resources: 1, Bytes: 1}); err == nil || !reflect.DeepEqual(page, DirectoryGroupInventoryPage{}) {
		t.Fatal("retained custody extended original deadline or disclosed progress", err)
	}
}

func TestDirectoryGroupInventoryPageCustodyRejectsAbsentOwnerAndNoProgressCursor(t *testing.T) {
	owner, original := directoryGroupInventoryCustodyCodec(t)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, test := range []struct {
		owner  *GroupsService
		ctx    context.Context
		cursor DirectoryGroupInventoryPageCursor
	}{{nil, t.Context(), original}, {&GroupsService{}, t.Context(), original}, {owner, nil, original}, {owner, cancelled, original}, {owner, t.Context(), DirectoryGroupInventoryPageCursor{}}} {
		if wire, err := test.owner.SealDirectoryGroupInventoryPageCursor(test.ctx, test.cursor); err == nil || wire != nil {
			t.Fatal("unusable owner or source acquired Group custody", err)
		}
		if page, err := test.owner.ContinueSealedDirectoryGroupInventoryPage(test.ctx, nil, scim.SnapshotBudget{Resources: 1, Bytes: 1}); err == nil || !reflect.DeepEqual(page, DirectoryGroupInventoryPage{}) {
			t.Fatal("unusable owner or context disclosed a Group page", err)
		}
	}
	for _, change := range []func(*DirectoryGroupInventoryPageCursor){
		func(c *DirectoryGroupInventoryPageCursor) { c.source.after = "" },
		func(c *DirectoryGroupInventoryPageCursor) { c.source.epoch.Revision = 0 },
	} {
		cursor := original
		change(&cursor)
		if wire, err := owner.SealDirectoryGroupInventoryPageCursor(t.Context(), cursor); err == nil || wire != nil {
			t.Fatal("incomplete source keyset acquired durable Group custody", err)
		}
	}
}
