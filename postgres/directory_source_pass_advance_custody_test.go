package scimpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// These fixtures exercise real native envelope custody without a database or
// authority provider. They prove restoration, not live Work authorization.
func advanceCustodyOriginal(t testing.TB, kind DirectorySourcePassCursorKind, expires time.Time) (*GroupsService, DirectoryUserInventoryPageCursor, []byte) {
	t.Helper()
	owner, cursor := directoryUserInventoryCustodyCodec(t, expires)
	if kind == DirectorySourcePassUserTerminal {
		cursor.after = ""
	}
	wire, err := owner.sealDirectorySourcePassCursor(context.Background(), kind, cursor)
	if err != nil || len(wire) == 0 {
		t.Fatal("retain native custody with its selected purpose", err)
	}
	return owner, cursor, wire
}

func advanceCustodyOriginalFields(t testing.TB, owner *GroupsService, kind DirectorySourcePassCursorKind, cursor DirectoryUserInventoryPageCursor) []identity.FeatureField {
	t.Helper()
	var observation DirectorySourceObservation
	var err error
	if kind == DirectorySourcePassUserTerminal {
		observation, err = (DirectoryUserInventoryTerminal{source: cursor}).restore(owner.native)
	} else {
		observation, err = cursor.restore(owner.native)
	}
	if err != nil {
		t.Fatal("restore exact original native observation", err)
	}
	source, err := observation.Field()
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := DirectorySourcePassEpochField(cursor.epoch)
	if err != nil {
		t.Fatal(err)
	}
	return []identity.FeatureField{source, epoch}
}

func advanceCustodyFieldsDigest(t testing.TB, fields []identity.FeatureField) [32]byte {
	t.Helper()
	wire, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	return sha256.Sum256(wire)
}

func TestDirectorySourcePassAdvanceCustodyPreservesExactOriginalAcrossProcessRestart(t *testing.T) {
	const child = "SCIM_ADVANCE_CUSTODY_CHILD"
	if os.Getenv(child) == "1" {
		var input struct {
			Kind     DirectorySourcePassCursorKind
			Retained []byte
			Expires  time.Time
		}
		if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
			t.Fatal(err)
		}
		owner, _ := directoryUserInventoryCustodyCodec(t, input.Expires)
		custody, err := owner.PrepareDirectorySourcePassAdvanceCustody(t.Context(), input.Kind, input.Retained)
		if err != nil {
			t.Fatal("fresh process could not authenticate original selected custody", err)
		}
		fields, err := custody.Fields()
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("advance-custody:%x\n", advanceCustodyFieldsDigest(t, fields))
		return
	}
	for _, kind := range []DirectorySourcePassCursorKind{DirectorySourcePassUserCursor, DirectorySourcePassGroupCursor, DirectorySourcePassUserTerminal} {
		t.Run(fmt.Sprint(uint8(kind)), func(t *testing.T) {
			owner, cursor, retained := advanceCustodyOriginal(t, kind, time.Time{})
			defer clear(retained)
			originalBytes := bytes.Clone(retained)
			defer clear(originalBytes)
			want := advanceCustodyOriginalFields(t, owner, kind, cursor)
			custody, err := owner.PrepareDirectorySourcePassAdvanceCustody(t.Context(), kind, retained)
			if err != nil {
				t.Fatal("prepare original native advance outside Work", err)
			}
			if got := fmt.Sprintf("%#v", custody); got != "scimpostgres.DirectorySourcePassAdvanceCustody(redacted)" {
				t.Fatal("prepared advance disclosed original source custody")
			}
			if wire, err := json.Marshal(custody); err == nil || wire != nil {
				t.Fatal("prepared advance exported original source custody")
			}
			if wire, err := custody.MarshalText(); err == nil || wire != nil {
				t.Fatal("prepared advance exported original source as text")
			}
			fields, err := custody.Fields()
			if err != nil || !reflect.DeepEqual(fields, want) || !bytes.Equal(retained, originalBytes) {
				t.Fatal("advance changed original source/epoch commitments or retained keyset", err)
			}
			fields[0].Value.Bytes[0] ^= 1
			again, err := custody.Fields()
			if err != nil || !reflect.DeepEqual(again, want) {
				t.Fatal("caller-owned fields changed prepared custody", err)
			}
			input, err := json.Marshal(struct {
				Kind     DirectorySourcePassCursorKind
				Retained []byte
				Expires  time.Time
			}{kind, retained, owner.native.config().CredentialExpiresAt})
			if err != nil {
				t.Fatal(err)
			}
			defer clear(input)
			command := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDirectorySourcePassAdvanceCustodyPreservesExactOriginalAcrossProcessRestart$")
			command.Env = append(os.Environ(), child+"=1")
			command.Stdin = bytes.NewReader(input)
			output, err := command.CombinedOutput()
			marker := fmt.Sprintf("advance-custody:%x\n", advanceCustodyFieldsDigest(t, want))
			if err != nil || !bytes.Contains(output, []byte(marker)) {
				t.Fatal("restart did not retain every original authority and epoch commitment", err, string(output))
			}
		})
	}
}

func TestDirectorySourcePassAdvanceCustodyRejectsWrongPurposeAndInvalidInput(t *testing.T) {
	for _, retainedKind := range []DirectorySourcePassCursorKind{DirectorySourcePassUserCursor, DirectorySourcePassGroupCursor, DirectorySourcePassUserTerminal} {
		owner, _, wire := advanceCustodyOriginal(t, retainedKind, time.Time{})
		t.Cleanup(func() { clear(wire) })
		for _, selected := range []DirectorySourcePassCursorKind{0, DirectorySourcePassUserCursor, DirectorySourcePassGroupCursor, DirectorySourcePassUserTerminal, 255} {
			if selected == retainedKind {
				continue
			}
			if got, err := owner.PrepareDirectorySourcePassAdvanceCustody(t.Context(), selected, wire); err == nil || !reflect.DeepEqual(got, DirectorySourcePassAdvanceCustody{}) {
				t.Fatal("advance converted native cursor purpose or accepted unknown kind")
			}
		}
		if retainedKind != DirectorySourcePassUserTerminal {
			if got, err := owner.PrepareDirectorySourcePassFinishCustody(t.Context(), wire); err == nil || !reflect.DeepEqual(got, DirectorySourcePassFinishCustody{}) {
				t.Fatal("ordinary advance custody became source-pass finish custody")
			}
		}
		for _, invalid := range [][]byte{nil, []byte("not-an-envelope"), make([]byte, directoryUserInventoryCursorCiphertextBytes+1)} {
			if got, err := owner.PrepareDirectorySourcePassAdvanceCustody(t.Context(), retainedKind, invalid); err == nil || !reflect.DeepEqual(got, DirectorySourcePassAdvanceCustody{}) {
				t.Fatal("missing or malformed custody prepared usable advance")
			}
		}
		foreign := *owner.native
		config := foreign.config()
		config.Scope.ConnectionID = "other-connection"
		foreign.config = func() Config { return config }
		if got, err := (&GroupsService{native: &foreign}).PrepareDirectorySourcePassAdvanceCustody(t.Context(), retainedKind, wire); err == nil || !reflect.DeepEqual(got, DirectorySourcePassAdvanceCustody{}) {
			t.Fatal("foreign configured connection restored advance custody")
		}
		cancelled, cancel := context.WithCancel(t.Context())
		cancel()
		for _, ctx := range []context.Context{nil, cancelled} {
			if got, err := owner.PrepareDirectorySourcePassAdvanceCustody(ctx, retainedKind, wire); err == nil || !reflect.DeepEqual(got, DirectorySourcePassAdvanceCustody{}) {
				t.Fatal("unusable caller context prepared usable advance")
			}
		}
	}
}

func TestDirectorySourcePassAdvanceCustodyOriginalDeadlineCannotBeRenewed(t *testing.T) {
	for _, kind := range []DirectorySourcePassCursorKind{DirectorySourcePassUserCursor, DirectorySourcePassGroupCursor, DirectorySourcePassUserTerminal} {
		owner, cursor := directoryUserInventoryCustodyCodec(t, time.Time{})
		if kind == DirectorySourcePassUserTerminal {
			cursor.after = ""
		}
		cursor.admission.ValidUntil = time.Now().UTC().Add(150 * time.Millisecond)
		cursor.admission.OrganizationValidUntil = cursor.admission.ValidUntil
		wire, err := owner.sealDirectorySourcePassCursor(t.Context(), kind, cursor)
		if err != nil {
			t.Fatal("retain genuinely short-lived native custody", err)
		}
		t.Cleanup(func() { clear(wire) })
		custody, err := owner.PrepareDirectorySourcePassAdvanceCustody(t.Context(), kind, wire)
		if err != nil {
			t.Fatal("prepare before original deadline", err)
		}
		if fields, err := custody.Fields(); err != nil || len(fields) != 2 {
			t.Fatal("valid original omitted commitments", err)
		}
		timer := time.NewTimer(time.Until(cursor.admission.ValidUntil) + time.Millisecond)
		select {
		case <-timer.C:
		case <-t.Context().Done():
			timer.Stop()
			t.Fatal(t.Context().Err())
		}
		if fields, err := custody.Fields(); err == nil || fields != nil {
			t.Fatal("prepared advance renewed original deadline")
		}
		if got, err := owner.PrepareDirectorySourcePassAdvanceCustody(t.Context(), kind, wire); err == nil || !reflect.DeepEqual(got, DirectorySourcePassAdvanceCustody{}) {
			t.Fatal("re-preparing expired retained custody renewed original authority")
		}
	}
}

func TestDirectorySourcePassAdvanceCustodyZeroDeniesAndStaysOpaque(t *testing.T) {
	var custody DirectorySourcePassAdvanceCustody
	if fields, err := custody.Fields(); err == nil || fields != nil {
		t.Fatal("zero advance custody supplied command commitments")
	}
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		if got := fmt.Sprintf(verb, custody); got != "scimpostgres.DirectorySourcePassAdvanceCustody(redacted)" {
			t.Fatal("advance diagnostic exposed retained native source")
		}
	}
	if wire, err := json.Marshal(custody); err == nil || wire != nil {
		t.Fatal("advance custody exported JSON")
	}
	if wire, err := custody.MarshalText(); err == nil || wire != nil {
		t.Fatal("advance custody exported text")
	}
	var missing *GroupsService
	for _, owner := range []*GroupsService{missing, new(GroupsService)} {
		if got, err := owner.PrepareDirectorySourcePassAdvanceCustody(t.Context(), DirectorySourcePassUserCursor, nil); err == nil || !reflect.DeepEqual(got, custody) {
			t.Fatal("missing owner prepared usable advance")
		}
		for _, fence := range []func(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command, DirectorySourcePassAdvanceCustody) error{
			owner.RequireDirectorySourcePassAdvanceCustody, owner.RequireDirectorySourcePassAdvanceCustodyAtCommit,
		} {
			if err := fence(t.Context(), kernel.Work{}, nil, identity.Command{}, custody); err == nil {
				t.Fatal("zero advance custody or unauthenticated Work reached source fence")
			}
		}
	}
}
