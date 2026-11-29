package scim_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

func TestConnectionDeleteRequestAcceptsCanonicalIdentityAndSuccessorVersion(t *testing.T) {
	for _, version := range []uint64{1, 2, math.MaxInt64, math.MaxUint64 - 1} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			request := scim.ConnectionDeleteRequest{ConnectionID: "AAAAAAAAAAAAAAAAAAAAAQ", ExpectedVersion: version}
			if err := request.Validate(); err != nil {
				t.Fatalf("valid storage-neutral delete request rejected: %v", err)
			}
			if request.ConnectionID != "AAAAAAAAAAAAAAAAAAAAAQ" || request.ExpectedVersion != version {
				t.Fatal("validation changed the exact identity or version")
			}
		})
	}
}

func TestConnectionDeleteRequestRejectsInvalidIdentityAndVersionWithRedactedError(t *testing.T) {
	for index, raw := range []string{
		"", "AAAAAAAAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAAAAAAAAR",
		"AAAAAAAAAAAAAAAAAAAAAQ=", " AAAAAAAAAAAAAAAAAAAAAQ",
		"AAAAAAAAAAAAAAAAAAAAAQ ", "connection-private-probe",
		"connection\nprivate-probe", "connection-é-private-probe",
		strings.Repeat("connection-private-probe", 100),
	} {
		t.Run(fmt.Sprintf("identity-%d", index), func(t *testing.T) {
			request := scim.ConnectionDeleteRequest{ConnectionID: scim.ConnectionID(raw), ExpectedVersion: 1}
			assertConnectionDeleteInvalidValue(t, request.Validate(), raw)
		})
	}
	for _, version := range []uint64{0, math.MaxUint64} {
		t.Run(fmt.Sprintf("version-%d", version), func(t *testing.T) {
			request := scim.ConnectionDeleteRequest{ConnectionID: "AAAAAAAAAAAAAAAAAAAAAQ", ExpectedVersion: version}
			assertConnectionDeleteInvalidValue(t, request.Validate(), "AAAAAAAAAAAAAAAAAAAAAQ")
		})
	}
}

func TestConnectionDeleteResultPreservesPendingUnknownLimitedAndDeletedObservations(t *testing.T) {
	for _, tc := range []struct {
		name        string
		status      organization.LifecycleCascadeStatus
		limitations []organization.CascadeExternalLimitation
	}{
		{name: "pending", status: organization.CascadeDeletionPending},
		{name: "unknown", status: organization.CascadeUnknown},
		{name: "deleted", status: organization.CascadeDeleted},
		{name: "limited", status: organization.CascadeCompletedLocalWithExternalLimitation, limitations: []organization.CascadeExternalLimitation{{ConsumerID: "scim", Code: organization.CascadeExternalDeleteUnsupported}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := connectionDeleteResultFixture()
			result.Deletion.Cascade.Status = tc.status
			result.Deletion.Cascade.ExternalLimitations = tc.limitations
			if err := result.Validate(); err != nil {
				t.Fatalf("valid delete observation rejected: %v", err)
			}
			if !result.Deletion.LocalAuthorityDenied || result.Deletion.Cascade.Status != tc.status || result.Deletion.Cascade.CascadeID != "AAAAAAAAAAAAAAAAAAAABA" || result.Deletion.Cascade.Generation != 42 {
				t.Fatal("validation changed the denial, status or exact cascade generation")
			}
		})
	}
}

func TestConnectionDeleteResultRejectsOtherLifecycleStatesAndMissingLocalDenial(t *testing.T) {
	for raw := 0; raw <= math.MaxUint8; raw++ {
		// The deletion projection admits only these four wire values from the
		// shared lifecycle contract, not every registered organization state.
		if raw == 5 || raw == 7 || raw == 8 || raw == 9 {
			continue
		}
		t.Run(fmt.Sprintf("status-%d", raw), func(t *testing.T) {
			result := connectionDeleteResultFixture()
			result.Deletion.Cascade.Status = organization.LifecycleCascadeStatus(raw)
			assertConnectionDeleteInvalidValue(t, result.Validate(), "")
		})
	}
	for _, status := range []organization.LifecycleCascadeStatus{
		organization.CascadeDeletionPending, organization.CascadeUnknown,
		organization.CascadeDeleted, organization.CascadeCompletedLocalWithExternalLimitation,
	} {
		t.Run(fmt.Sprintf("missing-denial-%d", status), func(t *testing.T) {
			result := connectionDeleteResultFixture()
			result.Deletion.LocalAuthorityDenied = false
			result.Deletion.Cascade.Status = status
			if status == organization.CascadeCompletedLocalWithExternalLimitation {
				result.Deletion.Cascade.ExternalLimitations = []organization.CascadeExternalLimitation{{ConsumerID: "audit", Code: organization.CascadeExternalDeleteUnsupported}}
			}
			assertConnectionDeleteInvalidValue(t, result.Validate(), "")
		})
	}
}

func TestConnectionDeleteResultValidatesSharedCascadeShape(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*organization.LifecycleCascadeResult)
	}{
		{"missing cascade", func(c *organization.LifecycleCascadeResult) { *c = organization.LifecycleCascadeResult{} }},
		{"zero identity", func(c *organization.LifecycleCascadeResult) { c.CascadeID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"noncanonical identity", func(c *organization.LifecycleCascadeResult) { c.CascadeID = "AAAAAAAAAAAAAAAAAAAABB" }},
		{"private identity", func(c *organization.LifecycleCascadeResult) { c.CascadeID = "cascade-private-probe" }},
		{"zero generation", func(c *organization.LifecycleCascadeResult) { c.Generation = 0 }},
		{"zero limitation code", func(c *organization.LifecycleCascadeResult) {
			c.ExternalLimitations = []organization.CascadeExternalLimitation{{ConsumerID: "scim", Code: 0}}
		}},
		{"unknown limitation code", func(c *organization.LifecycleCascadeResult) {
			c.ExternalLimitations = []organization.CascadeExternalLimitation{{ConsumerID: "scim", Code: 255}}
		}},
		{"duplicate limitation pair", func(c *organization.LifecycleCascadeResult) {
			limitation := organization.CascadeExternalLimitation{ConsumerID: "scim", Code: organization.CascadeExternalOutcomeUnknown}
			c.ExternalLimitations = []organization.CascadeExternalLimitation{limitation, limitation}
		}},
		{"limited without limitation", func(c *organization.LifecycleCascadeResult) {
			c.Status = organization.CascadeCompletedLocalWithExternalLimitation
		}},
		{"limited with pending work", func(c *organization.LifecycleCascadeResult) {
			c.Status = organization.CascadeCompletedLocalWithExternalLimitation
			c.ExternalLimitations = []organization.CascadeExternalLimitation{{ConsumerID: "scim", Code: organization.CascadeExternalWriteDisablementPending}}
		}},
		{"limited with unknown outcome", func(c *organization.LifecycleCascadeResult) {
			c.Status = organization.CascadeCompletedLocalWithExternalLimitation
			c.ExternalLimitations = []organization.CascadeExternalLimitation{{ConsumerID: "scim", Code: organization.CascadeExternalOutcomeUnknown}}
		}},
		{"deleted with limitation", func(c *organization.LifecycleCascadeResult) {
			c.Status = organization.CascadeDeleted
			c.ExternalLimitations = []organization.CascadeExternalLimitation{{ConsumerID: "scim", Code: organization.CascadeExternalDeleteUnsupported}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := connectionDeleteResultFixture()
			tc.change(&result.Deletion.Cascade)
			assertConnectionDeleteInvalidValue(t, result.Validate(), "cascade-private-probe")
		})
	}
	assertConnectionDeleteInvalidValue(t, (scim.ConnectionDeleteResult{}).Validate(), "")
}

func TestConnectionDeleteResultAllowsOnlyRegisteredDeletionLimitations(t *testing.T) {
	for _, consumer := range []string{"scim", "scim/organization", "sso", "audit"} {
		for _, code := range []organization.CascadeExternalLimitationCode{
			organization.CascadeExternalWriteDisablementPending,
			organization.CascadeExternalDeleteUnsupported,
			organization.CascadeExternalOutcomeUnknown,
		} {
			for _, status := range []organization.LifecycleCascadeStatus{organization.CascadeDeletionPending, organization.CascadeUnknown} {
				t.Run(fmt.Sprintf("%s-%d-%d", consumer, code, status), func(t *testing.T) {
					result := connectionDeleteResultFixture()
					result.Deletion.Cascade.Status = status
					result.Deletion.Cascade.ExternalLimitations = []organization.CascadeExternalLimitation{{ConsumerID: consumer, Code: code}}
					if err := result.Validate(); err != nil {
						t.Fatalf("registered deletion limitation rejected: %v", err)
					}
				})
			}
		}
	}
	for _, consumer := range []string{"", "organization", "identity", "SCIM", "scim/Organization", "scim ", "consumer-private-probe", strings.Repeat("x", 129)} {
		t.Run(fmt.Sprintf("unregistered-%q", consumer), func(t *testing.T) {
			result := connectionDeleteResultFixture()
			result.Deletion.Cascade.ExternalLimitations = []organization.CascadeExternalLimitation{{ConsumerID: consumer, Code: organization.CascadeExternalDeleteUnsupported}}
			assertConnectionDeleteInvalidValue(t, result.Validate(), consumer)
		})
	}
	for _, consumer := range []string{"scim", "scim/organization", "sso", "audit"} {
		t.Run("restore-limitation-"+consumer, func(t *testing.T) {
			result := connectionDeleteResultFixture()
			result.Deletion.Cascade.ExternalLimitations = []organization.CascadeExternalLimitation{{ConsumerID: consumer, Code: organization.CascadeExternalAuthorityNotRestored}}
			assertConnectionDeleteInvalidValue(t, result.Validate(), "")
		})
	}
}

func connectionDeleteResultFixture() scim.ConnectionDeleteResult {
	return scim.ConnectionDeleteResult{Deletion: scim.ConnectionDeletion{
		LocalAuthorityDenied: true,
		Cascade: organization.LifecycleCascadeResult{
			CascadeID: "AAAAAAAAAAAAAAAAAAAABA", Generation: 42,
			Status: organization.CascadeDeletionPending,
		},
	}}
}

func assertConnectionDeleteInvalidValue(t *testing.T, err error, raw string) {
	t.Helper()
	var failure *scim.Error
	if !errors.As(err, &failure) || failure.StatusCode() != 400 || failure.SCIMType() != "invalidValue" {
		t.Fatalf("expected typed SCIM invalidValue, got %T: %v", err, err)
	}
	if err.Error() != "scim: Invalid request" || fmt.Sprintf("%#v", err) != "scim: Invalid request" {
		t.Fatal("validation error did not retain its fixed redacted diagnostic")
	}
	encoded, marshalErr := json.Marshal(failure)
	if marshalErr != nil {
		t.Fatalf("validation error is not JSON serializable: %v", marshalErr)
	}
	const expected = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"400","scimType":"invalidValue","detail":"Invalid request"}`
	if string(encoded) != expected {
		t.Fatal("validation error did not retain the fixed SCIM error envelope")
	}
	if raw != "" && (strings.Contains(err.Error(), raw) || strings.Contains(string(encoded), raw)) {
		t.Fatal("validation error disclosed rejected input")
	}
}
