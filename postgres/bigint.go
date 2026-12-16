package scimpostgres

import (
	"math"

	identity "github.com/faustbrian/go-identity"
)

// bigintArgument converts a uint64 revision or count to its PostgreSQL
// bigint argument. Revisions reach SQL from caller-supplied scopes and from
// stored revision arithmetic, so a value above math.MaxInt64 is possible. It
// can match no stored row, so it fails closed as a conflict instead of
// wrapping to a negative bigint.
func bigintArgument(value uint64) (int64, error) {
	if value > math.MaxInt64 {
		return 0, identity.ConflictError{}
	}
	return int64(value), nil
}

// storedRevision converts a scanned bigint to a uint64 revision or count.
// A negative stored value is corrupt and fails closed as unavailable.
func storedRevision(value int64) (uint64, error) {
	if value < 0 {
		return 0, identity.UnavailableError{}
	}
	return uint64(value), nil
}

// smallintArgument converts a bounded page counter to its PostgreSQL
// smallint argument, failing closed as unavailable outside that range.
func smallintArgument(value uint16) (int16, error) {
	if value > math.MaxInt16 {
		return 0, identity.UnavailableError{}
	}
	return int16(value), nil
}

// storedSmallint converts a scanned smallint page counter to uint16. A
// negative stored value is corrupt and fails closed as unavailable.
func storedSmallint(value int16) (uint16, error) {
	if value < 0 {
		return 0, identity.UnavailableError{}
	}
	return uint16(value), nil
}

// boundedUint16 converts a bounded page count or Bulk ordinal to uint16,
// failing closed as unavailable outside that range.
func boundedUint16(value int) (uint16, error) {
	if value < 0 || value > math.MaxUint16 {
		return 0, identity.UnavailableError{}
	}
	return uint16(value), nil
}

// boundedUint32 converts a bounded length to uint32, failing closed as
// unavailable outside that range.
func boundedUint32(value int) (uint32, error) {
	if value < 0 || value > math.MaxUint32 {
		return 0, identity.UnavailableError{}
	}
	return uint32(value), nil
}
