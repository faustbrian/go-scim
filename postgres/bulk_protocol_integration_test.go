//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

func TestNativeBulkOnlyDiscoveryUsesCurrentAuthorityAndExecutorLimits(t *testing.T) {
	f, _, _ := nativeBulkExecutionFixture(t)
	policyCalls := 0
	policy := f.config.Authorization
	f.config.Authorization = configuredPolicy(func(ctx context.Context, decision authorization.DecisionContext) (authorization.Decision, error) {
		if decision.Request.Action == authorization.Action(scim.ServiceProviderConfig) {
			policyCalls++
		}
		return policy.Decide(ctx, decision)
	})
	requestPolicy := scim.BulkPolicy{MaxOperations: 12, MaxPayloadBytes: 32768, MaxOperationBytes: 4096}
	service, err := NewBulkService(groupsOnPool(t, f, f.pool), requestPolicy, scim.DefaultBulkResponsePolicy())
	if err != nil {
		t.Fatal(err)
	}
	selected, ok := any(service).(interface {
		ReadBulkOnlyServiceProviderConfig(context.Context, authentication.BearerCredential, scim.ProtocolAdmission) (scim.Response, error)
		BulkDiscoveryPageMax() int
		ReadBulkServiceProviderConfig(context.Context, authentication.BearerCredential, scim.ProtocolAdmission) (scim.Response, error)
	})
	if !ok {
		t.Fatal("native Bulk has no explicit Bulk-only discovery boundary and effective page limit")
	}
	if got := selected.BulkDiscoveryPageMax(); got != f.config.Limits.PageMax {
		t.Fatal("Bulk discovery page maximum differs from the configured native service", got, f.config.Limits.PageMax)
	}

	attempts, previousGatePolicyCalls := 0, 0
	var denial *scim.Error
	gate := func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
		attempts++
		invocation, err := currentInvocation(ctx)
		deadline, bounded := ctx.Deadline()
		if err != nil || !liveConnection(ctx, invocation.connection) || invocation.connection.Scope != f.config.Scope || invocation.connection.CredentialID != f.config.Credential.id ||
			invocation.connection.Version != f.config.ConnectionVersion || !bounded || !deadline.After(time.Now()) ||
			client.ID != f.config.ActorID || client.TenantID != f.config.Scope.TenantID || policyCalls <= previousGatePolicyCalls {
			t.Error("Bulk-only admission did not follow current native credential and policy authority")
			return scim.NewError(503, "")
		}
		previousGatePolicyCalls = policyCalls
		return denial
	}
	invalid := authentication.NewBearerCredential("fixture-unknown")
	if out, err := selected.ReadBulkOnlyServiceProviderConfig(f.ctx, invalid, gate); len(out.Body) != 0 || protocolStatus(err) != 401 || attempts != 0 || policyCalls != 0 {
		t.Fatal("invalid native credential reached Bulk-only policy/admission or disclosed discovery", attempts, policyCalls, err)
	}
	if out, err := selected.ReadBulkOnlyServiceProviderConfig(f.ctx, f.bearer, nil); len(out.Body) != 0 || protocolStatus(err) != 503 || attempts != 0 || policyCalls != 0 {
		t.Fatal("Bulk-only transport discovery must fail closed without admission", attempts, policyCalls, err)
	}

	denial = scim.NewRateLimitedError(1100 * time.Millisecond)
	out, err := selected.ReadBulkOnlyServiceProviderConfig(f.ctx, f.bearer, gate)
	var protocolError *scim.Error
	if len(out.Body) != 0 || attempts != 1 || policyCalls != 1 || !errors.As(err, &protocolError) || protocolError.StatusCode() != 429 || protocolError.RetryAfterSeconds() != 2 {
		t.Fatal("Bulk-only discovery did not preserve one quota denial without a body", attempts, policyCalls, err)
	}

	denial = nil
	out, err = selected.ReadBulkOnlyServiceProviderConfig(f.ctx, f.bearer, gate)
	var document struct {
		Schemas []string
		Bulk    struct {
			Supported                     bool
			MaxOperations, MaxPayloadSize int
		}
		Patch, ETag, Sort, ChangePassword struct{ Supported bool }
		Filter                            struct {
			Supported  bool
			MaxResults int
		}
	}
	if err != nil || out.Status != 200 || out.ContentType != "application/scim+json" || json.Unmarshal(out.Body, &document) != nil || attempts != 2 || policyCalls != 2 {
		t.Fatal("authorized native Bulk-only discovery did not enter exactly one shared gate", attempts, policyCalls, err)
	}
	if len(document.Schemas) != 1 || document.Schemas[0] != "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig" ||
		!document.Bulk.Supported || !document.Patch.Supported || !document.ETag.Supported || document.Filter.Supported || document.Sort.Supported || document.ChangePassword.Supported ||
		document.Bulk.MaxOperations != requestPolicy.MaxOperations || document.Bulk.MaxPayloadSize != requestPolicy.MaxPayloadBytes || document.Filter.MaxResults != selected.BulkDiscoveryPageMax() {
		t.Fatal("native Bulk-only discovery does not match executable capabilities and effective decoded-byte, operation and page limits", document)
	}

	f.deny.Store(true)
	if out, err := selected.ReadBulkOnlyServiceProviderConfig(f.ctx, f.bearer, gate); len(out.Body) != 0 || protocolStatus(err) != 403 || attempts != 2 || policyCalls != 3 {
		t.Fatal("Bulk-only discovery reused earlier policy authority or disclosed denied configuration", attempts, policyCalls, err)
	}
	f.deny.Store(false)
	legacy, err := selected.ReadBulkServiceProviderConfig(f.ctx, f.bearer, gate)
	if err != nil || legacy.Status != 200 || json.Unmarshal(legacy.Body, &document) != nil || !document.Filter.Supported || !document.Sort.Supported || !document.Bulk.Supported || attempts != 3 || policyCalls != 4 {
		t.Fatal("explicit Bulk-only discovery changed the existing native combined-profile method", attempts, policyCalls, err)
	}
}

func TestNativeBulkProtocolAdmitsOnceAfterAuthenticationAndBeforeWork(t *testing.T) {
	f, _, _ := nativeBulkExecutionFixture(t)
	requestPolicy := scim.BulkPolicy{MaxOperations: 12, MaxPayloadBytes: 32768, MaxOperationBytes: 4096}
	responsePolicy := scim.DefaultBulkResponsePolicy()
	service, err := NewBulkService(groupsOnPool(t, f, f.pool), requestPolicy, responsePolicy)
	if err != nil {
		t.Fatal(err)
	}
	selected, ok := any(service).(interface {
		BulkPolicies() (scim.BulkPolicy, scim.BulkResponsePolicy)
		ExecuteBulkProtocol(context.Context, scim.BulkRequest, scim.ProtocolAdmission) ([]byte, error)
		ReadBulkServiceProviderConfig(context.Context, authentication.BearerCredential, scim.ProtocolAdmission) (scim.Response, error)
	})
	if !ok {
		t.Fatal("native Bulk has no transport boundary sharing the executor's authority and policies")
	}
	if req, res := selected.BulkPolicies(); req != requestPolicy || res != responsePolicy {
		t.Fatal("transport did not receive the actual executor policies")
	}
	key, err := identity.NewIdempotencyKey([]byte("fixture-bulk-protocol-key"))
	if err != nil {
		t.Fatal(err)
	}
	request := scim.BulkRequest{Credential: f.bearer, Body: []byte(mixedCreateBulkFixture), IdempotencyKey: &key}
	attempts := 0
	var denial *scim.Error
	gate := func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
		attempts++
		if deadline, ok := ctx.Deadline(); !ok || !deadline.After(time.Now()) || client.ID != f.config.ActorID || client.TenantID != f.config.Scope.TenantID {
			t.Error("admission did not receive bounded native client authority")
			return scim.NewError(503, "")
		}
		return denial
	}

	invalid := request
	invalid.Credential = authentication.NewBearerCredential("fixture-unknown")
	if wire, err := selected.ExecuteBulkProtocol(f.ctx, invalid, gate); len(wire) != 0 || protocolStatus(err) != 401 || attempts != 0 {
		t.Fatal("invalid credential reached the admission gate or exposed output", len(wire), attempts, err)
	}
	if out, err := selected.ReadBulkServiceProviderConfig(f.ctx, invalid.Credential, gate); len(out.Body) != 0 || protocolStatus(err) != 401 || attempts != 0 {
		t.Fatal("unauthenticated discovery reached the gate or exposed output", attempts, err)
	}
	if wire, err := selected.ExecuteBulkProtocol(f.ctx, request, nil); len(wire) != 0 || protocolStatus(err) != 503 {
		t.Fatal("missing gate must fail closed for transport", len(wire), err)
	}
	f.deny.Store(true)
	if wire, err := selected.ExecuteBulkProtocol(f.ctx, request, gate); len(wire) != 0 || protocolStatus(err) != 403 || attempts != 0 {
		t.Fatal("native policy denial reached the gate or exposed output", len(wire), attempts, err)
	}
	f.deny.Store(false)

	denial = scim.NewRateLimitedError(1100 * time.Millisecond)
	wire, err := selected.ExecuteBulkProtocol(f.ctx, request, gate)
	var protocolError *scim.Error
	if len(wire) != 0 || attempts != 1 || !errors.As(err, &protocolError) || protocolError.StatusCode() != 429 || protocolError.RetryAfterSeconds() != 2 {
		t.Fatal("limited transport did not preserve the native quota denial", len(wire), attempts, err)
	}
	requireMixedBulkCounts(t, f, [8]int{})
	if out, err := selected.ReadBulkServiceProviderConfig(f.ctx, f.bearer, gate); len(out.Body) != 0 || protocolStatus(err) != 429 || attempts != 2 {
		t.Fatal("limited discovery disclosed configuration", attempts, err)
	}

	denial = scim.NewError(403, "")
	if wire, err := selected.ExecuteBulkProtocol(f.ctx, request, gate); len(wire) != 0 || protocolStatus(err) != 403 || attempts != 3 {
		t.Fatal("a transport scope denial must be redacted, not retried or turned into success", len(wire), attempts, err)
	}
	requireMixedBulkCounts(t, f, [8]int{})
	denial = nil
	discovery, err := selected.ReadBulkServiceProviderConfig(f.ctx, f.bearer, gate)
	var document struct {
		Bulk struct {
			Supported                     bool
			MaxOperations, MaxPayloadSize int
		}
	}
	if err != nil || discovery.Status != 200 || json.Unmarshal(discovery.Body, &document) != nil ||
		!document.Bulk.Supported || document.Bulk.MaxOperations != 12 || document.Bulk.MaxPayloadSize != 32768 || attempts != 4 {
		t.Fatal("authorized discovery did not share the actual executor limits", document, attempts, err)
	}

	first, err := selected.ExecuteBulkProtocol(f.ctx, request, gate)
	if err != nil || len(first) == 0 || attempts != 5 {
		t.Fatal("admitted transport did not execute the complete Bulk once", len(first), attempts, err)
	}
	if replay, err := selected.ExecuteBulkProtocol(f.ctx, request, gate); err != nil || !bytes.Equal(first, replay) || attempts != 6 {
		t.Fatal("terminal retry must pay once and replay the original bytes", attempts, err)
	}
	denial = scim.NewError(503, "")
	if replay, err := selected.ExecuteBulkProtocol(f.ctx, request, gate); len(replay) != 0 || protocolStatus(err) != 503 || attempts != 7 {
		t.Fatal("quota outage must withhold already retained results", len(replay), attempts, err)
	}
	requireMixedBulkCounts(t, f, [8]int{1, 1, 1, 3, 3, 3, 1, 2})
}
