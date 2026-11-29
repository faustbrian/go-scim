package scimpostgres

import (
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestSSOProviderConnectionSettlementHasOneSubjectPerGeneration(t *testing.T) {
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	first := SSOProviderConnectionSettlementScope{
		Inventory: SSOProviderConnectionInventoryScope{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider"},
		CascadeID: cascade, Generation: 1, Limit: 1,
	}
	if first.RecordID() == "" {
		t.Fatal("the original cascade generation lacks a stable lifecycle subject")
	}
	secondBatch := first
	secondBatch.ExpectedRevision, secondBatch.Limit = 20, 32
	if secondBatch.RecordID() != first.RecordID() {
		t.Fatal("batches for the same generation must share one transition stream")
	}
	newGeneration := first
	newGeneration.Generation++
	if newGeneration.RecordID() == first.RecordID() {
		t.Fatal("a later generation would collide with the first generation's zero-to-one transition")
	}
	foreign := first
	foreign.Inventory.ProviderID = "different-provider"
	if foreign.RecordID() == first.RecordID() {
		t.Fatal("the lifecycle record would not distinguish the exact provider")
	}
}

func TestSSOProviderConnectionSettlementDoesNotCrossUnresolvedTarget(t *testing.T) {
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	before := SSOProviderConnectionSettlementProgress{Revision: 3, SettledCount: 4, After: "previous"}
	from := []SSOProviderConnectionInventoryTarget{
		{ConnectionID: "retired-prefix", Version: 2, Managed: true},
		{ConnectionID: "unsupported-configured", Version: 1, Active: true},
		{ConnectionID: "visited-too-early", Version: 2, Managed: true},
	}
	got, err := settledSSOProviderConnectionPrefix(before, from, 4, command)
	want := SSOProviderConnectionSettlementProgress{Revision: 4, SettledCount: 5, After: "retired-prefix", CommandID: command}
	if err != nil || got != want {
		t.Fatalf("must only advance the proved prefix: %+v, %v", got, err)
	}
	if out, err := settledSSOProviderConnectionPrefix(want, from[1:], 4, command); !errors.As(err, new(identity.ConflictError)) || out != (SSOProviderConnectionSettlementProgress{}) {
		t.Fatal("an unresolved first connection cannot create a progress row", err)
	}
	if out, err := settledSSOProviderConnectionPrefix(before, from[:1], 1, command); err != nil || out != want {
		t.Fatal("a full page is not proof of exhaustion", err)
	}
	want.Exhausted = true
	if out, err := settledSSOProviderConnectionPrefix(before, from[:1], 2, command); err != nil || out != want {
		t.Fatal("a short page of all retired targets must finish the traversal", err)
	}
	if out, err := settledSSOProviderConnectionPrefix(SSOProviderConnectionSettlementProgress{}, nil, 1, command); err != nil ||
		out != (SSOProviderConnectionSettlementProgress{Revision: 1, Exhausted: true, CommandID: command}) {
		t.Fatal("a fenced empty provider can persist terminal initial progress", err)
	}
	before.SettledCount = math.MaxInt64
	if out, err := settledSSOProviderConnectionPrefix(before, from[:1], 1, command); !errors.As(err, new(identity.ConflictError)) || out != (SSOProviderConnectionSettlementProgress{}) {
		t.Fatal("overflow cannot wrap a durable progress count", err)
	}
}
