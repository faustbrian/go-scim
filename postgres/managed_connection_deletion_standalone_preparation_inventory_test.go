package scimpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestStandalonePreparationInventoryUsesBinaryOrderAndOriginalOpaqueCursor(t *testing.T) {
	// Raw 0xd0 sorts after 0x00, but its base64url spelling starts with '0'.
	raw := func(first byte) []byte { return append([]byte{first}, make([]byte, 15)...) }
	id := func(first byte) identity.CommandID {
		return identity.CommandID(base64.RawURLEncoding.EncodeToString(raw(first)))
	}
	rows := &standalonePreparationInventoryRows{items: []standalonePreparationInventoryRow{
		{true, true, raw(1)}, {true, true, raw(0xd0)}, {true, true, raw(0xff)},
	}}
	page, err := readConnectionDeletionStandalonePreparationPage(context.Background(), rows, nil, raw(0), 2)
	want := ConnectionDeletionStandalonePreparationPage{OriginalCommandIDs: []identity.CommandID{id(1), id(0xd0)}, NextAfter: id(0xd0)}
	if err != nil || !reflect.DeepEqual(page, want) || !rows.closed {
		t.Fatal("binary page or original canonical continuation changed", page, err)
	}
	continued := &standalonePreparationInventoryRows{items: []standalonePreparationInventoryRow{{true, true, raw(0xff)}}}
	page, err = readConnectionDeletionStandalonePreparationPage(context.Background(), continued, nil, raw(0xd0), 2)
	if err != nil || !reflect.DeepEqual(page.OriginalCommandIDs, []identity.CommandID{id(0xff)}) || page.NextAfter != "" {
		t.Fatal("continuation compared encoded ASCII instead of command bytes", page, err)
	}
}

func TestStandalonePreparationInventoryDistinguishesEmptyHeldAndUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name string
		rows []standalonePreparationInventoryRow
		want string
	}{
		{"known-only empty", []standalonePreparationInventoryRow{{true, true, nil}}, "empty"},
		{"held or wrong admission", []standalonePreparationInventoryRow{{true, false, nil}}, "forbidden"},
		{"unready not empty", []standalonePreparationInventoryRow{{false, false, nil}}, "unavailable"},
		{"missing evidence row", nil, "unavailable"},
		{"empty followed by evidence", []standalonePreparationInventoryRow{{true, true, nil}, {true, true, nil}}, "unavailable"},
		{"zero command", []standalonePreparationInventoryRow{{true, true, make([]byte, 16)}}, "unavailable"},
		{"malformed command", []standalonePreparationInventoryRow{{true, true, []byte{1}}}, "unavailable"},
		{"duplicate", []standalonePreparationInventoryRow{{true, true, standaloneInventoryTestCommand(2)}, {true, true, standaloneInventoryTestCommand(2)}}, "unavailable"},
		{"descending binary", []standalonePreparationInventoryRow{{true, true, standaloneInventoryTestCommand(0xd0)}, {true, true, standaloneInventoryTestCommand(1)}}, "unavailable"},
		{"cursor repeated", []standalonePreparationInventoryRow{{true, true, standaloneInventoryTestCommand(1)}}, "unavailable"},
		{"more than lookahead", []standalonePreparationInventoryRow{{true, true, standaloneInventoryTestCommand(2)}, {true, true, standaloneInventoryTestCommand(3)}, {true, true, standaloneInventoryTestCommand(4)}}, "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := &standalonePreparationInventoryRows{items: tc.rows}
			page, err := readConnectionDeletionStandalonePreparationPage(context.Background(), rows, nil, standaloneInventoryTestCommand(1), 1)
			var unavailable identity.UnavailableError
			var forbidden identity.ForbiddenError
			matches := tc.want == "empty" && err == nil || tc.want == "unavailable" && errors.As(err, &unavailable) || tc.want == "forbidden" && errors.As(err, &forbidden)
			if !matches || !reflect.DeepEqual(page, ConnectionDeletionStandalonePreparationPage{}) || !rows.closed {
				t.Fatal("failure or absence became a clean page", page, err)
			}
		})
	}
}

func TestStandalonePreparationInventoryBoundsAndReadFailures(t *testing.T) {
	items := make([]standalonePreparationInventoryRow, 33)
	for i := range items {
		items[i] = standalonePreparationInventoryRow{true, true, standaloneInventoryTestCommand(byte(i + 1))}
	}
	page, err := readConnectionDeletionStandalonePreparationPage(context.Background(), &standalonePreparationInventoryRows{items: items}, nil, nil, 32)
	if err != nil || len(page.OriginalCommandIDs) != 32 || page.NextAfter != page.OriginalCommandIDs[31] {
		t.Fatal("maximum bounded page must preserve one lookahead", page, err)
	}
	for _, kind := range []string{"query", "scan", "rows", "cancelled", "zero limit", "oversized limit"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			failure := errors.New("inventory read failed")
			rows := &standalonePreparationInventoryRows{items: items[:1]}
			var queryErr error
			limit := uint16(1)
			switch kind {
			case "query":
				queryErr = failure
			case "scan":
				rows.scanErr = failure
			case "rows":
				rows.rowErr = failure
			case "cancelled":
				cancel()
			case "zero limit":
				limit = 0
			case "oversized limit":
				limit = 33
			}
			page, err := readConnectionDeletionStandalonePreparationPage(ctx, rows, queryErr, nil, limit)
			if err == nil || !reflect.DeepEqual(page, ConnectionDeletionStandalonePreparationPage{}) {
				t.Fatal("read failure became clean inventory", page, err)
			}
		})
	}
}

func standaloneInventoryTestCommand(first byte) []byte {
	return append([]byte{first}, make([]byte, 15)...)
}

type standalonePreparationInventoryRow struct {
	ready, admitted bool
	command         []byte
}

type standalonePreparationInventoryRows struct {
	items           []standalonePreparationInventoryRow
	index           int
	closed          bool
	scanErr, rowErr error
}

func (r *standalonePreparationInventoryRows) Next() bool {
	if r.index == len(r.items) {
		return false
	}
	r.index++
	return true
}

func (r *standalonePreparationInventoryRows) Scan(dest ...any) error {
	if r.scanErr != nil {
		return r.scanErr
	}
	item := r.items[r.index-1]
	*dest[0].(*bool), *dest[1].(*bool), *dest[2].(*[]byte) = item.ready, item.admitted, item.command
	return nil
}

func (r *standalonePreparationInventoryRows) Close()     { r.closed = true }
func (r *standalonePreparationInventoryRows) Err() error { return r.rowErr }
