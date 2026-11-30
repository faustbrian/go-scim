package scimpostgres

import (
	"encoding/base64"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestBulkPreparationDispositionRejectsImpossibleReceipts(t *testing.T) {
	id := func(prefix byte) identity.CommandID {
		raw := [16]byte{prefix}
		return identity.CommandID(base64.RawURLEncoding.EncodeToString(raw[:]))
	}
	page := ConnectionDeletionBulkPreparationDispositionResult{
		CommandID: id(1), ParentID: id(2), Revision: 1, HoldRevision: 1, Disposed: 1000,
	}
	empty := ConnectionDeletionBulkPreparationDispositionResult{
		CommandID: id(1), Revision: 1, HoldRevision: 1, Exhausted: true,
	}
	if !validBulkPreparationDispositionResult(page) || !validBulkPreparationDispositionResult(empty) {
		t.Fatal("rejecting a bounded terminal parent or a legitimate empty completion")
	}
	for _, tc := range []struct {
		name string
		edit func(*ConnectionDeletionBulkPreparationDispositionResult)
	}{
		{"bad command", func(r *ConnectionDeletionBulkPreparationDispositionResult) { r.CommandID = "invalid" }},
		{"bad parent", func(r *ConnectionDeletionBulkPreparationDispositionResult) { r.ParentID = "invalid" }},
		{"same command and parent", func(r *ConnectionDeletionBulkPreparationDispositionResult) { r.ParentID = r.CommandID }},
		{"zero hold", func(r *ConnectionDeletionBulkPreparationDispositionResult) { r.HoldRevision = 0 }},
		{"overflow revision", func(r *ConnectionDeletionBulkPreparationDispositionResult) { r.Revision = math.MaxInt64 + 1 }},
		{"too many dispositions", func(r *ConnectionDeletionBulkPreparationDispositionResult) { r.Disposed++ }},
		{"no parent and not exhausted", func(r *ConnectionDeletionBulkPreparationDispositionResult) { r.ParentID = ""; r.Disposed = 0 }},
		{"no parent with disposition", func(r *ConnectionDeletionBulkPreparationDispositionResult) { r.ParentID = ""; r.Exhausted = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := page
			tc.edit(&r)
			if validBulkPreparationDispositionResult(r) {
				t.Fatal("impossible persisted result could be disclosed as an authoritative receipt")
			}
		})
	}
}
