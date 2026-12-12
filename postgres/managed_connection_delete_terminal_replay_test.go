package scimpostgres

import "testing"

func TestManagedDeleteSettledAdmissionDoesNotAuthorizeLiveApply(t *testing.T) {
	p := &managedDeletePhase{input: managedDeleteInput{
		CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", CascadeID: "AgICAgICAgICAgICAgICAg", ExpectedVersion: 1,
	}, eventID: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
	settled := managedDeleteEvidence{version: "3", state: "deleted", cascadeState: "deleted",
		cascade: string(p.input.CascadeID), generation: "1", cascadeVersion: "2", cascadeCommand: string(p.input.CommandID), eventID: p.eventID,
	}
	if !p.matchesSettledAdmission(settled) || p.matchesAdmission(settled) || p.matchesPredecessor(settled) {
		t.Fatal("an immutable historical successor was not separated from live admission and predecessor authority")
	}
	for _, tc := range []struct {
		name   string
		change func(*managedDeleteEvidence)
	}{
		{"pending connection", func(e *managedDeleteEvidence) { e.state = "deletion-pending" }},
		{"pending cascade", func(e *managedDeleteEvidence) { e.cascadeState = "pending" }},
		{"skipped terminal version", func(e *managedDeleteEvidence) { e.version = "4" }},
		{"other cascade", func(e *managedDeleteEvidence) { e.cascade = "AwMDAwMDAwMDAwMDAwMDAw" }},
		{"other generation", func(e *managedDeleteEvidence) { e.generation = "2" }},
		{"other original version", func(e *managedDeleteEvidence) { e.cascadeVersion = "3" }},
		{"other original command", func(e *managedDeleteEvidence) { e.cascadeCommand = "AwMDAwMDAwMDAwMDAwMDAw" }},
		{"other original trigger", func(e *managedDeleteEvidence) {
			e.eventID = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			foreign := settled
			tc.change(&foreign)
			if p.matchesSettledAdmission(foreign) {
				t.Fatal("mismatched or torn historical admission reached terminal evidence lookup")
			}
		})
	}
	p.input.ExpectedVersion = ^uint64(0) - 1
	settled.version, settled.cascadeVersion = "0", "18446744073709551615"
	if p.matchesSettledAdmission(settled) {
		t.Fatal("overflowed terminal successor was admitted")
	}
}
