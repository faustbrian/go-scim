package scimpostgres

import (
	"testing"
	"time"
)

// A source observation's read start and deadline carry no precision finer
// than PostgreSQL's microseconds, whatever the wall clock reports, so a
// stored deadline still equals the in-memory one after a round trip.
func TestDirectorySourceWindowIsMicrosecondExact(t *testing.T) {
	start := time.Date(2026, 12, 24, 10, 0, 0, 123456789, time.UTC)
	far := start.Add(time.Hour)
	gotStart, until := directorySourceWindow(start, far, far)
	if !gotStart.Equal(time.Date(2026, 12, 24, 10, 0, 0, 123456000, time.UTC)) || !until.Equal(gotStart.Add(20*time.Second)) {
		t.Fatal("window not truncated to microseconds", gotStart, until)
	}
	if until.Nanosecond()%1000 != 0 || gotStart.Nanosecond()%1000 != 0 {
		t.Fatal("window kept sub-microsecond precision", gotStart, until)
	}
	authority := start.Add(5*time.Second + 999)
	if _, until := directorySourceWindow(start, authority, far); !until.Equal(authority.Truncate(time.Microsecond)) || until.After(authority) {
		t.Fatal("authority bound not kept as the earlier deadline", until)
	}
	credential := start.Add(3*time.Second + 1)
	if _, until := directorySourceWindow(start, far, credential); !until.Equal(credential.Truncate(time.Microsecond)) {
		t.Fatal("credential bound not kept as the earlier deadline", until)
	}
	if _, until := directorySourceWindow(start.In(time.FixedZone("x", 3600)), far, far); until.Location() != time.UTC {
		t.Fatal("window not in UTC", until.Location())
	}
}
