package scimpostgres

import (
	"errors"
	"math"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestBigintArgumentRejectsRevisionsOutsideBigint(t *testing.T) {
	for _, value := range []uint64{0, 1, math.MaxInt64} {
		got, err := bigintArgument(value)
		if err != nil || uint64(got) != value {
			t.Fatalf("bigintArgument(%d) = %d, %v", value, got, err)
		}
	}
	for _, value := range []uint64{math.MaxInt64 + 1, math.MaxUint64} {
		if got, err := bigintArgument(value); got != 0 || !errors.As(err, new(identity.ConflictError)) {
			t.Fatalf("bigintArgument(%d) wrapped to %d, %v instead of a conflict", value, got, err)
		}
	}
}

func TestStoredConversionsRejectNegativeColumns(t *testing.T) {
	if got, err := storedRevision(math.MaxInt64); err != nil || got != math.MaxInt64 {
		t.Fatalf("storedRevision(max) = %d, %v", got, err)
	}
	if got, err := storedRevision(-1); got != 0 || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatalf("storedRevision(-1) = %d, %v", got, err)
	}
	if got, err := storedSmallint(math.MaxInt16); err != nil || got != math.MaxInt16 {
		t.Fatalf("storedSmallint(max) = %d, %v", got, err)
	}
	if got, err := storedSmallint(-1); got != 0 || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatalf("storedSmallint(-1) = %d, %v", got, err)
	}
}

func TestBoundedConversionsRejectOutOfRangeCounts(t *testing.T) {
	if got, err := smallintArgument(math.MaxInt16); err != nil || got != math.MaxInt16 {
		t.Fatalf("smallintArgument(max) = %d, %v", got, err)
	}
	if got, err := smallintArgument(math.MaxInt16 + 1); got != 0 || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatalf("smallintArgument(max+1) = %d, %v", got, err)
	}
	for _, value := range []int{-1, math.MaxUint16 + 1} {
		if got, err := boundedUint16(value); got != 0 || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatalf("boundedUint16(%d) = %d, %v", value, got, err)
		}
	}
	if got, err := boundedUint16(math.MaxUint16); err != nil || got != math.MaxUint16 {
		t.Fatalf("boundedUint16(max) = %d, %v", got, err)
	}
	if got, err := boundedUint32(-1); got != 0 || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatalf("boundedUint32(-1) = %d, %v", got, err)
	}
	if strconv.IntSize == 64 {
		wide := int64(math.MaxUint32)
		above := int(wide + 1)
		if got, err := boundedUint32(above); got != 0 || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatalf("boundedUint32(%d) = %d, %v", above, got, err)
		}
	}
	if strconv.IntSize == 64 {
		wide := int64(math.MaxUint32)
		maximum := int(wide)
		if got, err := boundedUint32(maximum); err != nil || got != math.MaxUint32 {
			t.Fatalf("boundedUint32(max) = %d, %v", got, err)
		}
	}
}

func TestUnstartedBulkChildOrdinalOutsideColumnMatchesNoRow(t *testing.T) {
	for ordinal, want := range map[int]int16{0: 0, 999: 999, -1: -1, 1000: -1, math.MaxInt32: -1, math.MinInt32: -1} {
		if got := (ConnectionDeletionUnstartedBulkChildScope{Ordinal: ordinal}).sqlOrdinal(); got != want {
			t.Fatalf("sqlOrdinal(%d) = %d, want %d", ordinal, got, want)
		}
	}
}
