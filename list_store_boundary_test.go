package scim_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/faustbrian/go-scim"
)

// hostileSnapshotStore returns a snapshot rewritten by mutate, ignoring the
// budget the service supplied, to model a store that breaks its contract.
type hostileSnapshotStore struct {
	*protocolStore
	mutate func(scim.Snapshot) scim.Snapshot
}

func (s hostileSnapshotStore) Snapshot(ctx context.Context, scope scim.Scope, _ scim.SnapshotBudget) (scim.Snapshot, error) {
	unbounded := scim.SnapshotBudget{Resources: 1 << 20, Bytes: 1 << 30}
	snap, err := s.protocolStore.Snapshot(ctx, scope, unbounded)
	if err != nil {
		return snap, err
	}
	return s.mutate(snap), nil
}

// hostileListFixture creates two users through the ordinary fixture, then
// serves lists through a service whose store snapshot is rewritten.
func hostileListFixture(t *testing.T, nameBytes int, limits func(*scim.Limits), mutate func(scim.Snapshot) scim.Snapshot) *protocolFixture {
	t.Helper()
	var config scim.Config
	f := configuredProtocolFixture(t, func(c *scim.Config) { config = *c })
	f.call(t, scim.UserCreate, "", "", userBody("alice", `,"displayName":"`+strings.Repeat("a", nameBytes)+`"`))
	f.call(t, scim.UserCreate, "", "", userBody("bob", `,"displayName":"`+strings.Repeat("b", nameBytes)+`"`))
	config.Store = hostileSnapshotStore{protocolStore: f.store, mutate: mutate}
	if limits != nil {
		limits(&config.Limits)
	}
	service, err := scim.NewUsersService(config)
	if err != nil {
		t.Fatal(err)
	}
	return &protocolFixture{service: service, store: f.store}
}

// TestListRefusesASnapshotThatBreaksTheStoreContract refuses a snapshot with
// a repeated resource ID (503), one over the snapshot byte budget the store
// was given (400 tooMany), a stored attribute of the wrong type (503) and a
// page whose encoding exceeds ResponseBytes (400 tooMany).
func TestListRefusesASnapshotThatBreaksTheStoreContract(t *testing.T) {
	same := func(s scim.Snapshot) scim.Snapshot { return s }
	duplicate := func(s scim.Snapshot) scim.Snapshot {
		s.Resources = append(s.Resources, s.Resources[0])
		return s
	}
	numericName := func(s scim.Snapshot) scim.Snapshot {
		for i := range s.Resources {
			attributes := map[string]any{}
			for k, v := range s.Resources[i].Attributes {
				attributes[k] = v
			}
			attributes["displayName"] = json.Number("1")
			s.Resources[i].Attributes = attributes
		}
		return s
	}
	for name, tc := range map[string]struct {
		nameBytes int
		limits    func(*scim.Limits)
		mutate    func(scim.Snapshot) scim.Snapshot
		query     scim.Query
		status    int
		scimType  string
	}{
		"repeated resource ID":     {64, nil, duplicate, scim.Query{}, 503, ""},
		"over the snapshot budget": {64, func(l *scim.Limits) { l.SnapshotBytes = 64 }, same, scim.Query{}, 400, "tooMany"},
		// resourceDocument refuses the mistyped value before any sorting.
		"mistyped stored attribute": {64, nil, numericName, scim.Query{}, 503, ""},
		// Coverage only: the final encode refuses the same page with the same
		// error, so the per-item preflight's early stop is not observable.
		"page over ResponseBytes": {7000, func(l *scim.Limits) { l.ResponseBytes = 12 << 10 }, same, scim.Query{}, 400, "tooMany"},
	} {
		f := hostileListFixture(t, tc.nameBytes, tc.limits, tc.mutate)
		if err := f.deny(t, scim.Request{Operation: scim.UserList, Query: tc.query}, tc.status, tc.scimType); err == nil {
			t.Fatal("a contract-breaking snapshot was listed", name)
		}
	}
}
