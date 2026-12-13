//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5"
)

type directoryUserInventoryCustodyProcessInput struct {
	Database string
	Expiry   time.Time
	Retained []byte
	Budget   scim.SnapshotBudget
}

func TestDirectoryUserInventoryPageCustodyContinuesRealPageAcrossProcessRestart(t *testing.T) {
	const child = "SCIM_USER_INVENTORY_CUSTODY_PG_CHILD"
	if os.Getenv(child) == "1" {
		var input directoryUserInventoryCustodyProcessInput
		if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
			t.Fatal(err)
		}
		owner := directoryUserInventoryCustodyProcessOwner(t, input)
		page, err := owner.ContinueSealedDirectoryUserInventoryPage(t.Context(), input.Retained, input.Budget)
		if err != nil || len(page.Users) != 1 || page.Complete {
			t.Fatal("fresh process could not read actual native successor", err)
		}
		fmt.Printf("inventory-page:%s:%x\n", page.Users[0].ResourceID, directoryUserInventoryCustodyDigest(t, page.Next))
		return
	}
	f, groups := nativeGroupsFixture(t)
	installDirectorySourceEpoch(t, f)
	for _, name := range []string{"CustodyRestartOne", "CustodyRestartTwo", "CustodyRestartThree"} {
		createDirectoryObservedUser(t, f, name)
	}
	observation, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	budget := scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}
	first, err := groups.ReadDirectoryUserInventoryPage(f.ctx, observation, budget)
	if err != nil || first.Complete || len(first.Users) != 1 {
		t.Fatal("actual original native page", err)
	}
	retained, err := groups.SealDirectoryUserInventoryPageCursor(f.ctx, first.Next)
	if err != nil {
		t.Fatal(err)
	}
	want, err := groups.ContinueDirectoryUserInventoryPage(f.ctx, first.Next, budget)
	if err != nil || len(want.Users) != 1 || want.Next.admission != first.Next.admission || want.Epoch != first.Epoch {
		t.Fatal("actual expected native successor", err)
	}
	before := directoryGroupInventoryState(t, f)
	input, err := json.Marshal(directoryUserInventoryCustodyProcessInput{
		Database: f.pool.Raw().Config().ConnConfig.Database, Expiry: f.config.CredentialExpiresAt,
		Retained: retained, Budget: budget,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(input)
	command := exec.CommandContext(f.ctx, os.Args[0], "-test.run=^TestDirectoryUserInventoryPageCustodyContinuesRealPageAcrossProcessRestart$")
	command.Env = append(os.Environ(), child+"=1")
	command.Stdin = bytes.NewReader(input)
	output, err := command.CombinedOutput()
	marker := fmt.Sprintf("inventory-page:%s:%x\n", want.Users[0].ResourceID, directoryUserInventoryCustodyDigest(t, want.Next))
	if err != nil || !bytes.Contains(output, []byte(marker)) {
		t.Fatal("process restart changed actual successor, keyset, epoch or original admission", err, string(output))
	}
	if directoryGroupInventoryState(t, f) != before {
		t.Fatal("durable continuation changed native state, grants, audit or receipts")
	}
}

// Recompose the same trusted fixture deployment without initializing a new
// connection, observing fresh authority or inheriting any parent runtime value.
// All credential/key material below is the existing disposable native fixture.
func directoryUserInventoryCustodyProcessOwner(t *testing.T, input directoryUserInventoryCustodyProcessInput) *GroupsService {
	t.Helper()
	id, owned := strings.CutPrefix(input.Database, "scim_")
	if !owned {
		t.Fatal("expected owned native-fixture database")
	}
	if _, err := identity.ParseSubjectID(id); err != nil {
		t.Fatal("expected owned native-fixture database ID")
	}
	dsn := os.Getenv("SCIM_POSTGRES_TEST_DSN")
	parsed, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || parsed.Host != "127.0.0.1" || parsed.Database != "scim_test" {
		t.Fatal("explicit disposable loopback scim_test required")
	}
	pool, err := database.Connect(t.Context(), database.Config{DSN: dsn, MaxConns: 2, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database = input.Database
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error("restart pool cleanup", err)
		}
	})
	policy := configuredPolicy(func(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
		if ctx.Err() != nil || d.Validate() != nil {
			return authorization.Decision{}, authorization.ErrDecisionUnavailable
		}
		return authorization.Decision{Outcome: authorization.Allow, Revision: d.PolicyRevision}, nil
	})
	query := kernel.CommandQueryPolicy{Authorization: policy, Clock: clock.System{}, PolicyVersion: 1}
	requestKeys, err := kernel.NewRequestKeyConfig("scim-native-test", [32]byte{71}, query)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := NewConfiguredCredential("credential-a", authentication.NewBearerCredential("configured-native-scim-test-credential-with-entropy-bound"), [32]byte{72})
	if err != nil {
		t.Fatal(err)
	}
	schema := identity.AttributeSchema{ID: "scim-fixture", Version: 1}
	for _, name := range []string{"scim_user_name", "scim_display_name"} {
		schema.Fields = append(schema.Fields, identity.FieldPolicy{Name: name, Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteSystem, Sensitivity: identity.SensitivityPersonal, MigrationVersion: 1})
	}
	fields, err := identity.NewAttributeProcessor(schema, policy, func(_ context.Context, _ identity.NormalizationPolicy, value identity.AttributeScalar) (identity.AttributeScalar, error) {
		return value, nil
	}, identity.AttributeProcessorConfig{Clock: clock.System{}, MaximumDuration: time.Second, PolicyVersion: 1, ValidateCanonicalUserID: func(_ context.Context, id identity.UserID) error {
		_, err := identity.ParseSubjectID(string(id))
		return err
	}, ValidateValue: func(context.Context, identity.FieldPolicy, identity.AttributeValue) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	config := Config{
		Scope:             scim.Scope{TenantID: "tenant-a", OrganizationID: "organization-a", ProviderID: "configured-provider", ConnectionID: "connection-a"},
		ConnectionVersion: 1, Credential: credential, CredentialExpiresAt: input.Expiry,
		ActorID: "scim-service", PolicyID: "scim-policy", ConfigurationID: "native-scim-fixture-v1", PolicyVersion: 1,
		Authorization: policy, AuthorityNamespace: "scim-test", GlobalAuthorityID: "scim-deployment",
		Fields: fields, FieldSchema: schema, UserNameField: "scim_user_name", DisplayNameField: "scim_display_name",
		Coordinator: kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {73}}, QueryPolicy: &query, AdmissionPolicy: &query},
		RequestKeys: requestKeys, IntentKey: [32]byte{74}, ActiveEnvelopeKeyID: "native-input",
		Limits: scim.DefaultLimits(), BaseURL: "https://scim.example.test/v2", MaximumDuration: 3 * time.Second,
	}
	keys, err := keyring.New(map[string][]byte{"native-input": bytes.Repeat([]byte{75}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	native, err := NewService(pool, config, keys)
	if err != nil {
		t.Fatal(err)
	}
	groups, err := NewGroupsService(native, 0)
	if err != nil {
		t.Fatal(err)
	}
	return groups
}

func TestDirectoryUserInventoryPageCustodyRejectsChangedLiveEpochAndAuthority(t *testing.T) {
	for _, mode := range []string{"old epoch", "withdrawn connection", "foreign connection"} {
		t.Run(mode, func(t *testing.T) {
			f, groups := nativeGroupsFixture(t)
			installDirectorySourceEpoch(t, f)
			createDirectoryObservedUser(t, f, "CustodyOriginalOne")
			createDirectoryObservedUser(t, f, "CustodyOriginalTwo")
			observation, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
			if err != nil {
				t.Fatal(err)
			}
			budget := scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}
			page, err := groups.ReadDirectoryUserInventoryPage(f.ctx, observation, budget)
			if err != nil || page.Complete {
				t.Fatal(err)
			}
			retained, err := groups.SealDirectoryUserInventoryPageCursor(f.ctx, page.Next)
			if err != nil {
				t.Fatal(err)
			}
			config := f.config
			switch mode {
			case "old epoch":
				createDirectoryObservedUser(t, f, "CustodyLaterCommit")
			case "withdrawn connection":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET state='revoked',version=version+1 WHERE connection_id=$1`, f.config.Scope.ConnectionID); err != nil {
					t.Fatal(err)
				}
			case "foreign connection":
				config.Scope.ConnectionID = "custody-other-connection"
			}
			native, err := NewService(f.pool, config, f.keys)
			if err != nil {
				t.Fatal(err)
			}
			restarted, err := NewGroupsService(native, 0)
			if err != nil {
				t.Fatal(err)
			}
			before := directoryGroupInventoryState(t, f)
			got, err := restarted.ContinueSealedDirectoryUserInventoryPage(f.ctx, retained, budget)
			if err == nil || !reflect.DeepEqual(got, DirectoryUserInventoryPage{}) {
				t.Fatal("retained historical custody replaced exact current authority or epoch", err)
			}
			if directoryGroupInventoryState(t, f) != before {
				t.Fatal("denied durable continuation changed retained native state")
			}
		})
	}
}
