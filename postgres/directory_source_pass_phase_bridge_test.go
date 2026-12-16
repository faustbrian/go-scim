package scimpostgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

func TestDirectorySourcePassPhaseBridgeZeroStateDenies(t *testing.T) {
	var absent *GroupsService
	for _, owner := range []*GroupsService{absent, new(GroupsService)} {
		wire, err := owner.SealDirectoryUserInventoryTerminal(context.Background(), DirectoryUserInventoryTerminal{})
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) || wire != nil {
			t.Fatal("zero terminal or missing source owner issued retained custody", err)
		}
		page, err := owner.ContinueSealedDirectoryUserInventoryToGroups(context.Background(), nil, scim.SnapshotBudget{Resources: 1, Bytes: 1})
		if !errors.As(err, &forbidden) || !reflect.DeepEqual(page, DirectoryGroupInventoryPage{}) {
			t.Fatal("missing owner or terminal disclosed a Groups page", err)
		}
	}
}

func TestDirectorySourcePassPhaseBridgeTerminalDiagnosticsStayOpaque(t *testing.T) {
	terminal := DirectoryUserInventoryTerminal{}
	if got := fmt.Sprintf("%#v", terminal); got != "scimpostgres.DirectoryUserInventoryTerminal(redacted)" {
		t.Fatal("terminal diagnostic exposed native source custody")
	}
	if wire, err := json.Marshal(terminal); err == nil || wire != nil {
		t.Fatal("generic serialization exported terminal source custody", err)
	}
	if wire, err := terminal.MarshalText(); err == nil || wire != nil {
		t.Fatal("text serialization exported terminal source custody", err)
	}
}
