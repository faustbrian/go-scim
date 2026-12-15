package scim_test

import (
	"encoding/binary"
	"fmt"
	"math"
	"strings"
	"testing"

	scim "github.com/faustbrian/go-scim"
)

func TestConnectionReconcileRequestPreservesExactSelectorAndExplicitMode(t *testing.T) {
	for _, mode := range []scim.ConnectionReconcileMode{scim.ConnectionReconcileDryRun, scim.ConnectionReconcileApply} {
		for _, version := range []uint64{1, math.MaxUint64} {
			t.Run(fmt.Sprintf("mode-%d-version-%d", mode, version), func(t *testing.T) {
				request := connectionReconcileRequestFixture()
				request.Mode = mode
				request.ExpectedVersion = version
				request.Cursor = "owner-issued+opaque/cursor=="
				original := request
				if err := request.Validate(scim.DefaultLimits()); err != nil {
					t.Fatalf("valid selector rejected: %v", err)
				}
				if request != original {
					t.Fatal("validation changed the exact selector")
				}
			})
		}
	}
}

func TestConnectionReconcileRequestRejectsInvalidSelectorWithRedactedError(t *testing.T) {
	for _, raw := range []string{"", "AAAAAAAAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAAAAAAAAR", "AAAAAAAAAAAAAAAAAAAAAQ=", "private-connection-probe"} {
		t.Run("connection-"+raw, func(t *testing.T) {
			request := connectionReconcileRequestFixture()
			request.ConnectionID = scim.ConnectionID(raw)
			assertConnectionDeleteInvalidValue(t, request.Validate(scim.DefaultLimits()), raw)
		})
	}
	request := connectionReconcileRequestFixture()
	request.ExpectedVersion = 0
	assertConnectionDeleteInvalidValue(t, request.Validate(scim.DefaultLimits()), "")
	for raw := 0; raw <= math.MaxUint8; raw++ {
		if scim.ConnectionReconcileMode(raw) == scim.ConnectionReconcileDryRun || scim.ConnectionReconcileMode(raw) == scim.ConnectionReconcileApply {
			continue
		}
		request.Mode = scim.ConnectionReconcileMode(raw)
		request.ExpectedVersion = 1
		assertConnectionDeleteInvalidValue(t, request.Validate(scim.DefaultLimits()), "")
	}
}

func TestConnectionReconcileRequestHonorsEffectivePageSnapshotAndCursorBounds(t *testing.T) {
	limits := scim.DefaultLimits()
	limits.PageDefault, limits.PageMax = 1, 3
	limits.SnapshotResources = 2
	limits.StringBytes = 8
	request := connectionReconcileRequestFixture()
	request.Limit = 2
	request.Cursor = strings.Repeat("x", limits.StringBytes)
	if err := request.Validate(limits); err != nil {
		t.Fatalf("exact effective snapshot/cursor bound rejected: %v", err)
	}
	for _, limit := range []uint16{0, 3, math.MaxUint16} {
		request.Limit = limit
		assertConnectionDeleteInvalidValue(t, request.Validate(limits), "")
	}
	request.Limit = 2
	request.Cursor += "x"
	assertConnectionDeleteInvalidValue(t, request.Validate(limits), request.Cursor)
	request.Cursor = ""
	limits.SnapshotResources = 10
	request.Limit = 3
	if err := request.Validate(limits); err != nil {
		t.Fatalf("exact effective page bound rejected: %v", err)
	}
	request.Limit = 4
	assertConnectionDeleteInvalidValue(t, request.Validate(limits), "")
	assertConnectionDeleteInvalidValue(t, request.Validate(scim.Limits{}), "")
}

func TestConnectionReconcileResultBindsCountsToExactConnectionVersionAndMode(t *testing.T) {
	for _, mode := range []scim.ConnectionReconcileMode{scim.ConnectionReconcileDryRun, scim.ConnectionReconcileApply} {
		request := connectionReconcileRequestFixture()
		request.Mode = mode
		result := connectionReconcileResultFixture()
		result.Mode = mode
		result.Examined = 5
		result.Counts = scim.ConnectionReconcileCounts{Create: 1, Update: 1, Suspend: 1, Remove: 1, Conflict: 1}
		original := result
		if err := result.Validate(request, scim.DefaultLimits()); err != nil {
			t.Fatalf("valid attributable result rejected: %v", err)
		}
		if result != original {
			t.Fatal("validation changed an original attributable result")
		}
	}
	for _, change := range []func(*scim.ConnectionReconcileResult){
		func(r *scim.ConnectionReconcileResult) { r.Scope.TenantID = "" },
		func(r *scim.ConnectionReconcileResult) { r.Scope.OrganizationID = "AAAAAAAAAAAAAAAAAAAAAA" },
		func(r *scim.ConnectionReconcileResult) { r.Scope.ProviderID = "invalid/provider" },
		func(r *scim.ConnectionReconcileResult) { r.Scope.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAAAg" },
		func(r *scim.ConnectionReconcileResult) { r.ConnectionVersion = 0 },
		func(r *scim.ConnectionReconcileResult) { r.ConnectionVersion++ },
		func(r *scim.ConnectionReconcileResult) { r.Mode = scim.ConnectionReconcileApply },
		func(r *scim.ConnectionReconcileResult) { r.Mode = 255 },
	} {
		result := connectionReconcileResultFixture()
		change(&result)
		assertConnectionDeleteInvalidValue(t, result.Validate(connectionReconcileRequestFixture(), scim.DefaultLimits()), "")
	}
	assertConnectionDeleteInvalidValue(t, (scim.ConnectionReconcileResult{}).Validate(connectionReconcileRequestFixture(), scim.DefaultLimits()), "")
}

func TestConnectionReconcileResultBoundsExclusivePlanClassificationsWithoutOverflow(t *testing.T) {
	request := connectionReconcileRequestFixture()
	for _, counts := range []scim.ConnectionReconcileCounts{
		{Create: math.MaxUint32, Update: 2},
		{Update: math.MaxUint32, Suspend: 2},
		{Suspend: math.MaxUint32, Remove: 2},
		{Remove: math.MaxUint32, Conflict: 2},
		{Conflict: math.MaxUint32, Create: 2},
		{Create: 3, Update: 3},
	} {
		result := connectionReconcileResultFixture()
		result.Examined = 5
		result.Counts = counts
		assertConnectionDeleteInvalidValue(t, result.Validate(request, scim.DefaultLimits()), "")
	}
	result := connectionReconcileResultFixture()
	result.Examined = uint32(request.Limit) + 1
	assertConnectionDeleteInvalidValue(t, result.Validate(request, scim.DefaultLimits()), "")
	result.Examined = 0
	result.Counts.Conflict = 1
	assertConnectionDeleteInvalidValue(t, result.Validate(request, scim.DefaultLimits()), "")
	result.Counts = scim.ConnectionReconcileCounts{}
	if err := result.Validate(request, scim.DefaultLimits()); err != nil {
		t.Fatalf("empty completed page rejected: %v", err)
	}
	assertConnectionDeleteInvalidValue(t, result.Validate(scim.ConnectionReconcileRequest{}, scim.DefaultLimits()), "")
}

func TestConnectionReconcileResultSeparatesPaginationFromUnknownOriginalRecovery(t *testing.T) {
	request := connectionReconcileRequestFixture()
	request.Mode = scim.ConnectionReconcileApply
	result := connectionReconcileResultFixture()
	result.Mode = request.Mode
	for _, cursor := range []struct{ next, recovery string }{
		{}, {next: "next-page"}, {recovery: "original-command"},
	} {
		result.NextCursor, result.ReconciliationCursor = cursor.next, cursor.recovery
		if err := result.Validate(request, scim.DefaultLimits()); err != nil {
			t.Fatalf("valid continuation/recovery shape rejected: %v", err)
		}
	}
	result.NextCursor = "next-page"
	assertConnectionDeleteInvalidValue(t, result.Validate(request, scim.DefaultLimits()), "")
	result.ReconciliationCursor = ""
	limits := scim.DefaultLimits()
	limits.StringBytes = 8
	assertConnectionDeleteInvalidValue(t, result.Validate(request, limits), result.NextCursor)
	result.NextCursor = ""
	result.ReconciliationCursor = "private-recovery-probe"
	assertConnectionDeleteInvalidValue(t, result.Validate(request, limits), result.ReconciliationCursor)
}

func FuzzConnectionReconcileValidation(f *testing.F) {
	validCounts := make([]byte, 20)
	for offset := 0; offset < len(validCounts); offset += 4 {
		binary.LittleEndian.PutUint32(validCounts[offset:offset+4], 1)
	}
	f.Add([]byte("next-page"), uint8(scim.ConnectionReconcileDryRun), uint16(5), uint64(1), uint64(1), uint32(5), validCounts, uint8(0))
	f.Add([]byte("original-command"), uint8(scim.ConnectionReconcileApply), uint16(1), uint64(math.MaxUint64), uint64(math.MaxUint64), uint32(0), []byte{}, uint8(1))
	f.Add([]byte{0, 0xff, '\n'}, uint8(0), uint16(0), uint64(0), uint64(1), uint32(math.MaxUint32), []byte{0xff, 0xff, 0xff, 0xff, 2}, uint8(2))
	f.Add([]byte("cursor"), uint8(scim.ConnectionReconcileApply), uint16(5), uint64(1), uint64(2), uint32(5), validCounts, uint8(4))
	f.Add([]byte("cursor"), uint8(scim.ConnectionReconcileDryRun), uint16(5), uint64(1), uint64(1), uint32(5), []byte{0xff, 0xff, 0xff, 0xff, 2}, uint8(0))

	f.Fuzz(func(t *testing.T, cursor []byte, mode uint8, limit uint16, version, resultVersion uint64, examined uint32, countInput []byte, flags uint8) {
		limits := scim.DefaultLimits()
		limits.PageDefault, limits.PageMax, limits.SnapshotResources = 1, 8, 5
		limits.StringBytes = 64
		if len(cursor) > limits.StringBytes+1 {
			cursor = cursor[:limits.StringBytes+1]
		}
		var countBytes [20]byte
		copy(countBytes[:], countInput)

		request := connectionReconcileRequestFixture()
		request.Mode, request.Limit, request.ExpectedVersion = scim.ConnectionReconcileMode(mode), limit, version
		request.Cursor = string(cursor)
		result := connectionReconcileResultFixture()
		expectedScope := result.Scope
		result.Mode, result.ConnectionVersion, result.Examined = request.Mode, resultVersion, examined
		result.Counts = scim.ConnectionReconcileCounts{
			Create: binary.LittleEndian.Uint32(countBytes[0:4]), Update: binary.LittleEndian.Uint32(countBytes[4:8]),
			Suspend: binary.LittleEndian.Uint32(countBytes[8:12]), Remove: binary.LittleEndian.Uint32(countBytes[12:16]),
			Conflict: binary.LittleEndian.Uint32(countBytes[16:20]),
		}
		switch flags & 3 {
		case 0:
			result.NextCursor = string(cursor)
		case 1:
			result.ReconciliationCursor = string(cursor)
		case 2:
			result.NextCursor, result.ReconciliationCursor = string(cursor), string(cursor)
		}
		if flags&4 != 0 {
			result.Scope.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAABA"
		}
		if flags&8 != 0 {
			result.Mode = scim.ConnectionReconcileMode(mode ^ 1)
		}
		if flags&16 != 0 {
			result.Scope.TenantID = ""
		}
		if flags&32 != 0 {
			result.Scope.OrganizationID = ""
		}
		if flags&64 != 0 {
			result.Scope.ProviderID = "invalid/provider"
		}
		if flags&128 != 0 {
			request.ConnectionID = ""
		}
		originalRequest, originalResult := request, result

		requestErr := request.Validate(limits)
		if requestErr == nil {
			if (request.Mode != scim.ConnectionReconcileDryRun && request.Mode != scim.ConnectionReconcileApply) ||
				request.ExpectedVersion == 0 || request.ConnectionID != expectedScope.ProviderConnectionID ||
				request.Limit == 0 || int(request.Limit) > limits.PageMax || int(request.Limit) > limits.SnapshotResources ||
				len(request.Cursor) > limits.StringBytes {
				t.Fatal("accepted request escaped the explicit selector or effective bounds")
			}
		} else {
			assertConnectionDeleteInvalidValue(t, requestErr, "")
		}
		resultErr := result.Validate(request, limits)
		if request != originalRequest || result != originalResult {
			t.Fatal("validation changed an exact original selector or observation")
		}
		if resultErr != nil {
			assertConnectionDeleteInvalidValue(t, resultErr, "")
			return
		}
		classified := uint64(result.Counts.Create) + uint64(result.Counts.Update) + uint64(result.Counts.Suspend) +
			uint64(result.Counts.Remove) + uint64(result.Counts.Conflict)
		if requestErr != nil || result.Scope != expectedScope || result.Mode != request.Mode ||
			result.ConnectionVersion != request.ExpectedVersion || classified > uint64(result.Examined) ||
			result.Examined > uint32(request.Limit) || len(result.NextCursor) > limits.StringBytes ||
			len(result.ReconciliationCursor) > limits.StringBytes || (result.NextCursor != "" && result.ReconciliationCursor != "") {
			t.Fatal("accepted result escaped exact attribution, closed mode, version, counts or continuation bounds")
		}
	})
}

func connectionReconcileRequestFixture() scim.ConnectionReconcileRequest {
	return scim.ConnectionReconcileRequest{
		ConnectionID: "AAAAAAAAAAAAAAAAAAAAAQ", ExpectedVersion: 1,
		Mode: scim.ConnectionReconcileDryRun, Limit: 5,
	}
}

func connectionReconcileResultFixture() scim.ConnectionReconcileResult {
	return scim.ConnectionReconcileResult{
		Scope: scim.ConnectionScope{
			TenantID: "AAAAAAAAAAAAAAAAAAAAAg", OrganizationID: "AAAAAAAAAAAAAAAAAAAAAw",
			ProviderID: "provider", ProviderConnectionID: "AAAAAAAAAAAAAAAAAAAAAQ",
		},
		ConnectionVersion: 1, Mode: scim.ConnectionReconcileDryRun,
	}
}
