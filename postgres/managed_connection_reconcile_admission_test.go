package scimpostgres

import (
	"crypto/sha256"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedReconcileRequestRequiresExactRootSelectorAndNativeRetryKey(t *testing.T) {
	request := managedReconcileAdmissionRequest(t)
	if err := request.validate(scim.DefaultLimits()); err != nil {
		t.Fatal("valid closed native request rejected", err)
	}
	for _, change := range []func(*managedReconcileRequest){
		func(r *managedReconcileRequest) { r.key = identity.IdempotencyKey{} },
		func(r *managedReconcileRequest) { r.selector.ExpectedVersion = 0 },
		func(r *managedReconcileRequest) { r.selector.ConnectionID = "AAAAAAAAAAAAAAAAAAAAAA" },
		func(r *managedReconcileRequest) { r.selector.Mode = 0 },
		func(r *managedReconcileRequest) { r.selector.Limit = 0 },
		func(r *managedReconcileRequest) {
			r.selector.Cursor = strings.Repeat("x", scim.DefaultLimits().StringBytes+1)
		},
	} {
		changed := request
		change(&changed)
		if err := changed.validate(scim.DefaultLimits()); err == nil {
			t.Fatal("incomplete native request accepted")
		} else {
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) {
				t.Fatalf("invalid request lost the native typed error: %T", err)
			}
		}
	}
}

func TestManagedReconcileIntentBindsExactSelectorConfigurationAndEffectivePlan(t *testing.T) {
	request := managedReconcileAdmissionRequest(t)
	const org organization.ID = "AAAAAAAAAAAAAAAAAAAAAg"
	limits := scim.DefaultLimits()
	intent, err := managedReconcileIntent(request.selector, org, "reconcile-profile", limits)
	if err != nil {
		t.Fatal(err)
	}
	original, ok := intent.Fields()
	if !ok {
		t.Fatal("native request intent was not constructed")
	}
	for _, change := range []func(*scim.ConnectionReconcileRequest, *organization.ID, *string, *scim.Limits){
		func(r *scim.ConnectionReconcileRequest, _ *organization.ID, _ *string, _ *scim.Limits) {
			r.ConnectionID = "AAAAAAAAAAAAAAAAAAAAAw"
		},
		func(r *scim.ConnectionReconcileRequest, _ *organization.ID, _ *string, _ *scim.Limits) {
			r.ExpectedVersion++
		},
		func(r *scim.ConnectionReconcileRequest, _ *organization.ID, _ *string, _ *scim.Limits) {
			r.Mode = scim.ConnectionReconcileApply
		},
		func(r *scim.ConnectionReconcileRequest, _ *organization.ID, _ *string, _ *scim.Limits) {
			r.Cursor = "next-page"
		},
		func(r *scim.ConnectionReconcileRequest, _ *organization.ID, _ *string, _ *scim.Limits) { r.Limit++ },
		func(_ *scim.ConnectionReconcileRequest, o *organization.ID, _ *string, _ *scim.Limits) {
			*o = "AAAAAAAAAAAAAAAAAAAABA"
		},
		func(_ *scim.ConnectionReconcileRequest, _ *organization.ID, c *string, _ *scim.Limits) {
			*c = "another-profile"
		},
		func(_ *scim.ConnectionReconcileRequest, _ *organization.ID, _ *string, l *scim.Limits) {
			l.SnapshotResources--
		},
		func(_ *scim.ConnectionReconcileRequest, _ *organization.ID, _ *string, l *scim.Limits) {
			l.SnapshotBytes--
		},
		func(_ *scim.ConnectionReconcileRequest, _ *organization.ID, _ *string, l *scim.Limits) {
			l.ResourceAttributes--
		},
	} {
		selector, owner, configuration, effective := request.selector, org, "reconcile-profile", limits
		change(&selector, &owner, &configuration, &effective)
		changed, err := managedReconcileIntent(selector, owner, configuration, effective)
		if err != nil {
			t.Fatal("valid changed intent rejected", err)
		}
		fields, _ := changed.Fields()
		if reflect.DeepEqual(fields, original) {
			t.Fatal("behavior-bearing change retained the original request intent")
		}
	}
	for _, invalid := range []struct {
		organization  organization.ID
		configuration string
	}{{"", "reconcile-profile"}, {org, ""}, {org, "configuration private"}} {
		if _, err := managedReconcileIntent(request.selector, invalid.organization, invalid.configuration, limits); err == nil {
			t.Fatal("invalid intent scope or configuration accepted")
		}
	}
	request.selector.Cursor = string([]byte{0xff})
	first, err := managedReconcileIntent(request.selector, org, "reconcile-profile", limits)
	if err != nil {
		t.Fatal("bounded opaque cursor bytes rejected", err)
	}
	request.selector.Cursor = string([]byte{0xfe})
	second, err := managedReconcileIntent(request.selector, org, "reconcile-profile", limits)
	if err != nil {
		t.Fatal(err)
	}
	firstFields, _ := first.Fields()
	secondFields, _ := second.Fields()
	if reflect.DeepEqual(firstFields, secondFields) {
		t.Fatal("JSON replacement collapsed distinct exact cursor bytes")
	}
}

func TestManagedReconcileCanonicalSelectorUsesExactBoundedCursorBytes(t *testing.T) {
	request := managedReconcileAdmissionRequest(t)
	limits := scim.DefaultLimits()
	request.selector.Cursor = strings.Repeat("\x00", limits.StringBytes)
	wire, err := managedReconcileCanonicalBytes(request.selector, limits)
	if err != nil || len(wire) == 0 || len(wire) > 1024 {
		t.Fatal("maximum root cursor did not retain bounded canonical correlation", err)
	}
	if _, err := kernel.NewCanonicalRequestKey(wire); err != nil {
		t.Fatal("selector did not use the real canonical key owner", err)
	}
	original := sha256.Sum256(wire)
	for _, cursor := range []string{"", "next-page", string([]byte{0xff}), string([]byte{0xfe})} {
		request.selector.Cursor = cursor
		changed, err := managedReconcileCanonicalBytes(request.selector, limits)
		if err != nil || sha256.Sum256(changed) == original {
			t.Fatal("changed exact cursor retained original canonical correlation", err)
		}
		original = sha256.Sum256(changed)
	}
	request.selector.Mode = 0
	if wire, err := managedReconcileCanonicalBytes(request.selector, limits); err == nil || wire != nil {
		t.Fatal("invalid selector produced canonical admission input")
	}
}

func TestManagedReconcileOriginalCommandUsesOnlyExactUpstreamBindingAndClosedOperation(t *testing.T) {
	request := managedReconcileAdmissionRequest(t)
	scope := scim.ConnectionScope{
		TenantID: "AAAAAAAAAAAAAAAAAAAAAg", OrganizationID: "AAAAAAAAAAAAAAAAAAAAAw",
		ProviderID: "provider", ProviderConnectionID: request.selector.ConnectionID,
	}
	registration := managedReconcileRegistration()
	if registration.Contributor.Owner != "scim/postgres" || registration.Contributor.ContractID != "identity.scim.managed-reconcile" || registration.Contributor.Version != 1 ||
		registration.Operation.Owner != "scim" || registration.Operation.OperationID != "identity.scim.connection-reconcile" || registration.Operation.SchemaID != "identity.scim.connection-reconcile.managed-v1" ||
		registration.Operation.SchemaVersion != 1 || registration.Operation.RecordRequirement != identity.FeatureRecordRequired || registration.Operation.VersionPolicy != identity.FeatureVersionSequentialOrUnchanged {
		t.Fatal("original command selected a different native owner or record policy")
	}
	binding := identity.CommandBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAABA", TenantID: scope.TenantID, UserID: "AAAAAAAAAAAAAAAAAAAABQ",
		ActorID: "AAAAAAAAAAAAAAAAAAAABQ", ActorKind: authorization.SubjectUser,
		OperationID: registration.Operation.OperationID, SchemaID: registration.Operation.SchemaID, SchemaVersion: 1,
		PolicyID: "reconcile-policy", PolicyVersion: 1, CorrelationID: "AAAAAAAAAAAAAAAAAAAABA", RecordID: string(scope.ProviderConnectionID),
	}
	for _, version := range []uint64{1, math.MaxUint64} {
		request.selector.ExpectedVersion = version
		command, err := managedReconcileOriginalCommand(binding, scope, request.selector, "reconcile-profile", scim.DefaultLimits())
		if err != nil {
			t.Fatal("valid exact original command rejected", err)
		}
		feature, ok := command.Feature()
		if !ok || feature.Binding != binding || feature.Operation != registration.Operation {
			t.Fatal("original command changed native identity, scope or schema")
		}
	}
	for _, change := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.CommandID = "" },
		func(b *identity.CommandBinding) { b.TenantID = "AAAAAAAAAAAAAAAAAAAABg" },
		func(b *identity.CommandBinding) { b.ActorID = "AAAAAAAAAAAAAAAAAAAABg" },
		func(b *identity.CommandBinding) { b.OperationID = "identity.scim.connection-update" },
		func(b *identity.CommandBinding) { b.SchemaID = "identity.scim.connection-reconcile.other-v1" },
		func(b *identity.CommandBinding) { b.RecordID = "AAAAAAAAAAAAAAAAAAAABg" },
		func(b *identity.CommandBinding) { b.PolicyVersion = 0 },
	} {
		changed := binding
		change(&changed)
		if command, err := managedReconcileOriginalCommand(changed, scope, request.selector, "reconcile-profile", scim.DefaultLimits()); err == nil || command != (identity.Command{}) {
			t.Fatal("foreign or malformed binding produced an original command")
		}
	}
}

func FuzzManagedReconcileAdmission(f *testing.F) {
	f.Add([]byte("next-page"), uint8(scim.ConnectionReconcileDryRun), uint16(5), uint64(1))
	f.Add([]byte{0xff, 0, '\n'}, uint8(scim.ConnectionReconcileApply), uint16(1), uint64(math.MaxUint64))
	f.Add([]byte{}, uint8(0), uint16(0), uint64(0))
	f.Fuzz(func(t *testing.T, cursor []byte, mode uint8, limit uint16, version uint64) {
		limits := scim.DefaultLimits()
		limits.PageDefault, limits.PageMax, limits.SnapshotResources, limits.StringBytes = 1, 8, 5, 64
		if len(cursor) > limits.StringBytes+1 {
			cursor = cursor[:limits.StringBytes+1]
		}
		selector := scim.ConnectionReconcileRequest{
			ConnectionID: "AAAAAAAAAAAAAAAAAAAAAQ", ExpectedVersion: version,
			Mode: scim.ConnectionReconcileMode(mode), Limit: limit, Cursor: string(cursor),
		}
		intent, intentErr := managedReconcileIntent(selector, "AAAAAAAAAAAAAAAAAAAAAg", "reconcile-profile", limits)
		canonical, canonicalErr := managedReconcileCanonicalBytes(selector, limits)
		if selector.Validate(limits) != nil {
			if intentErr == nil || canonicalErr == nil || canonical != nil {
				t.Fatal("invalid selector produced native admission input")
			}
			return
		}
		if intentErr != nil || canonicalErr != nil || len(canonical) == 0 || len(canonical) > 1024 {
			t.Fatal("valid bounded selector failed native admission construction")
		}
		if _, ok := intent.Fields(); !ok {
			t.Fatal("accepted selector returned zero upstream intent")
		}
		if _, err := kernel.NewCanonicalRequestKey(canonical); err != nil {
			t.Fatal("accepted selector escaped the existing canonical key owner")
		}
		repeated, err := managedReconcileCanonicalBytes(selector, limits)
		if err != nil || string(canonical) != string(repeated) {
			t.Fatal("exact retry changed canonical correlation")
		}
	})
}

func managedReconcileAdmissionRequest(t *testing.T) managedReconcileRequest {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte("native-reconcile-key"))
	if err != nil {
		t.Fatal(err)
	}
	return managedReconcileRequest{
		selector: scim.ConnectionReconcileRequest{ConnectionID: "AAAAAAAAAAAAAAAAAAAAAQ", ExpectedVersion: 1, Mode: scim.ConnectionReconcileDryRun, Limit: 5},
		key:      key,
	}
}
