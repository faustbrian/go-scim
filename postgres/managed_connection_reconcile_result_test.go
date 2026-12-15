package scimpostgres

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	scim "github.com/faustbrian/go-scim"
)

func managedReconcileResultFixture() (managedReconcileResultBinding, scim.ConnectionReconcileResult) {
	cursor := newManagedReconcileCursorFixture()
	binding := managedReconcileResultBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAABA", Fingerprint: [32]byte{8},
		Scope: cursor.scope, Selector: cursor.selector, Configuration: cursor.configuration, Limits: cursor.limits,
	}
	result := scim.ConnectionReconcileResult{
		Scope: binding.Scope, ConnectionVersion: binding.Selector.ExpectedVersion, Mode: binding.Selector.Mode,
		Examined: 5, Counts: scim.ConnectionReconcileCounts{Create: 1, Update: 1, Suspend: 1, Remove: 1, Conflict: 1},
		NextCursor: cursor.encode(managedReconcilePosition{resourceType: "Group"}),
	}
	return binding, result
}

func TestManagedReconcileRetainedResultPreservesOriginalFacts(t *testing.T) {
	binding, result := managedReconcileResultFixture()
	for _, next := range []string{"", result.NextCursor} {
		result.NextCursor = next
		wire, err := encodeManagedReconcileResult(binding, result)
		if err != nil {
			t.Fatal("finalized dry-run result rejected", err)
		}
		second, err := encodeManagedReconcileResult(binding, result)
		if err != nil || !bytes.Equal(wire, second) {
			t.Fatal("retained result encoding is not deterministic", err)
		}
		got, err := decodeManagedReconcileResult(binding, wire)
		if err != nil || got != result {
			t.Fatal("original finalized result changed on replay", err)
		}
		wire[0] = '!'
		if got != result {
			t.Fatal("detached result aliases retained wire")
		}
	}
}

func TestManagedReconcileRetainedResultBindsCompleteOriginalOwnerAndSelector(t *testing.T) {
	binding, result := managedReconcileResultFixture()
	wire, err := encodeManagedReconcileResult(binding, result)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		change func(*managedReconcileResultBinding)
	}{
		{"command", func(b *managedReconcileResultBinding) { b.CommandID = "AAAAAAAAAAAAAAAAAAAABQ" }},
		{"fingerprint", func(b *managedReconcileResultBinding) { b.Fingerprint[0]++ }},
		{"tenant", func(b *managedReconcileResultBinding) { b.Scope.TenantID = "AAAAAAAAAAAAAAAAAAAABQ" }},
		{"organization", func(b *managedReconcileResultBinding) { b.Scope.OrganizationID = "AAAAAAAAAAAAAAAAAAAABQ" }},
		{"provider", func(b *managedReconcileResultBinding) { b.Scope.ProviderID = "directory-two" }},
		{"connection", func(b *managedReconcileResultBinding) {
			b.Scope.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAABQ"
			b.Selector.ConnectionID = b.Scope.ProviderConnectionID
		}},
		{"version", func(b *managedReconcileResultBinding) { b.Selector.ExpectedVersion++ }},
		{"mode", func(b *managedReconcileResultBinding) { b.Selector.Mode = scim.ConnectionReconcileApply }},
		{"limit", func(b *managedReconcileResultBinding) { b.Selector.Limit++ }},
		{"cursor", func(b *managedReconcileResultBinding) { b.Selector.Cursor = "another-original-page" }},
		{"configuration", func(b *managedReconcileResultBinding) { b.Configuration += "-next" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := binding
			test.change(&changed)
			if got, err := decodeManagedReconcileResult(changed, wire); err == nil || got != (scim.ConnectionReconcileResult{}) {
				t.Fatal("foreign owner or selector recovered the original result")
			}
		})
	}
	fields := reflect.TypeOf(binding.Limits)
	for i := 0; i < fields.NumField(); i++ {
		t.Run(fields.Field(i).Name, func(t *testing.T) {
			changed := binding
			field := reflect.ValueOf(&changed.Limits).Elem().Field(i)
			field.SetInt(field.Int() - 1)
			if got, err := decodeManagedReconcileResult(changed, wire); err == nil || got != (scim.ConnectionReconcileResult{}) {
				t.Fatal("changed effective limits recovered the original result")
			}
		})
	}
}

func TestManagedReconcileRetainedResultHashesExactOpaqueSelectorBytes(t *testing.T) {
	binding, result := managedReconcileResultFixture()
	binding.Selector.Cursor = string([]byte{0xff, 0, 'x'})
	wire, err := encodeManagedReconcileResult(binding, result)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decodeManagedReconcileResult(binding, wire); err != nil || got != result {
		t.Fatal("exact opaque original selector did not round trip", err)
	}
	binding.Selector.Cursor = string([]byte{0xfe, 0, 'x'})
	if got, err := decodeManagedReconcileResult(binding, wire); err == nil || got != (scim.ConnectionReconcileResult{}) {
		t.Fatal("UTF-8 replacement merged different original selectors")
	}
	const privateCursor = "synthetic-private-cursor-not-retained"
	binding.Selector.Cursor = privateCursor
	wire, err = encodeManagedReconcileResult(binding, result)
	if err != nil || bytes.Contains(wire, []byte(privateCursor)) {
		t.Fatal("result wire retained raw caller cursor content", err)
	}
	binding.Selector.Cursor = strings.Repeat("\x00", binding.Limits.StringBytes)
	wire, err = encodeManagedReconcileResult(binding, result)
	if err != nil || len(wire) > managedReconcileResultMaximumBytes {
		t.Fatal("maximum root selector cursor escaped the fixed result bound", err)
	}
}

func TestManagedReconcileRetainedResultRejectsUncertainOrUnprovenSuccess(t *testing.T) {
	binding, result := managedReconcileResultFixture()
	for _, change := range []func(*scim.ConnectionReconcileResult){
		func(r *scim.ConnectionReconcileResult) {
			r.ReconciliationCursor = "original-uncertain"
			r.NextCursor = ""
		},
		func(r *scim.ConnectionReconcileResult) { r.ReconciliationCursor = "original-uncertain" },
		func(r *scim.ConnectionReconcileResult) { r.Scope.TenantID = "AAAAAAAAAAAAAAAAAAAABQ" },
		func(r *scim.ConnectionReconcileResult) { r.ConnectionVersion++ },
		func(r *scim.ConnectionReconcileResult) { r.Mode = scim.ConnectionReconcileApply },
		func(r *scim.ConnectionReconcileResult) { r.Examined++ },
		func(r *scim.ConnectionReconcileResult) { r.Counts.Create++ },
		func(r *scim.ConnectionReconcileResult) { r.NextCursor = "synthetic-private-next" },
		func(r *scim.ConnectionReconcileResult) { r.NextCursor += "=" },
	} {
		changed := result
		change(&changed)
		if wire, err := encodeManagedReconcileResult(binding, changed); err == nil || wire != nil {
			t.Fatal("invalid or unresolved result was sealed as finalized success")
		}
	}
	binding.Selector.Cursor = result.NextCursor
	if wire, err := encodeManagedReconcileResult(binding, result); err == nil || wire != nil {
		t.Fatal("original page was retained as its own next page")
	}
}

func TestManagedReconcileRetainedResultRejectsNoncanonicalAndMismatchedFrames(t *testing.T) {
	binding, result := managedReconcileResultFixture()
	wire, err := encodeManagedReconcileResult(binding, result)
	if err != nil {
		t.Fatal(err)
	}
	var frame managedReconcileResultFrame
	if err := json.Unmarshal(wire, &frame); err != nil {
		t.Fatal(err)
	}
	changed := frame
	changed.Binding.Fingerprint[0]++
	tampered, err := json.Marshal(changed)
	if err != nil {
		t.Fatal(err)
	}
	changed = frame
	changed.Version++
	wrongVersion, err := json.Marshal(changed)
	if err != nil {
		t.Fatal(err)
	}
	changed = frame
	changed.Examined = 0
	impossibleCounts, err := json.Marshal(changed)
	if err != nil {
		t.Fatal(err)
	}
	indented, err := json.MarshalIndent(frame, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{
		nil, []byte("null"), wire[:len(wire)-1], append(append([]byte{}, wire...), '\n'),
		append(append([]byte{}, wire...), wire...), indented, tampered, wrongVersion, impossibleCounts,
		bytes.Replace(wire, []byte(`"Version":1`), []byte(`"Version":1,"Version":1`), 1),
		bytes.Replace(wire, []byte(`"Version":1`), []byte(`"version":1`), 1),
		bytes.Replace(wire, []byte(`"Version":1`), []byte(`"Version":1,"Unknown":true`), 1),
		bytes.Repeat([]byte(" "), managedReconcileResultMaximumBytes+1),
	} {
		if got, err := decodeManagedReconcileResult(binding, raw); err == nil || got != (scim.ConnectionReconcileResult{}) {
			t.Fatal("malformed, noncanonical or mismatched retained result disclosed facts")
		}
	}
}

func TestManagedReconcileRetainedResultRejectsInvalidNativeBinding(t *testing.T) {
	binding, result := managedReconcileResultFixture()
	wire, err := encodeManagedReconcileResult(binding, result)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*managedReconcileResultBinding){
		func(b *managedReconcileResultBinding) { b.CommandID = "" },
		func(b *managedReconcileResultBinding) { b.Fingerprint = [32]byte{} },
		func(b *managedReconcileResultBinding) { b.Scope.ProviderID = "invalid/provider" },
		func(b *managedReconcileResultBinding) { b.Scope.OrganizationID = "" },
		func(b *managedReconcileResultBinding) { b.Selector.ConnectionID = "" },
		func(b *managedReconcileResultBinding) { b.Selector.Mode = scim.ConnectionReconcileApply },
		func(b *managedReconcileResultBinding) { b.Configuration = "private configuration" },
		func(b *managedReconcileResultBinding) { b.Limits.SnapshotBytes = 0 },
	} {
		changed := binding
		change(&changed)
		if encoded, err := encodeManagedReconcileResult(changed, result); err == nil || encoded != nil {
			t.Fatal("invalid native binding produced retained result")
		}
		if got, err := decodeManagedReconcileResult(changed, wire); err == nil || got != (scim.ConnectionReconcileResult{}) {
			t.Fatal("invalid native binding recovered retained result")
		}
	}
}
