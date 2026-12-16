package scimpostgres

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestDirectorySourcePassFinishCustodyZeroDeniesAndStaysOpaque(t *testing.T) {
	var custody DirectorySourcePassFinishCustody
	if fields, err := custody.Fields(); err == nil || fields != nil {
		t.Fatal("zero finish custody supplied command commitments")
	}
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		if got := fmt.Sprintf(verb, custody); got != "scimpostgres.DirectorySourcePassFinishCustody(redacted)" {
			t.Fatal("finish diagnostic exposed original observation or epoch")
		}
	}
	if wire, err := json.Marshal(custody); err == nil || wire != nil {
		t.Fatal("finish custody implicitly exported its original source")
	}
	if wire, err := custody.MarshalText(); err == nil || wire != nil {
		t.Fatal("finish custody exported text instead of retaining native custody")
	}
	var missing *GroupsService
	for _, owner := range []*GroupsService{missing, new(GroupsService)} {
		prepared, err := owner.PrepareDirectorySourcePassFinishCustody(context.Background(), nil)
		if err == nil || !reflect.DeepEqual(prepared, custody) {
			t.Fatal("missing owner or terminal prepared usable finish custody")
		}
		for _, fence := range []func(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command, DirectorySourcePassFinishCustody) error{
			owner.RequireDirectorySourcePassFinishCustody, owner.RequireDirectorySourcePassFinishCustodyAtCommit,
		} {
			if err := fence(t.Context(), kernel.Work{}, nil, identity.Command{}, custody); err == nil {
				t.Fatal("zero finish custody or unauthenticated Work reached a source fence")
			}
		}
	}
}
