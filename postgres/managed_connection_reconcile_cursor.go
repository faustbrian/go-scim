package scimpostgres

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

// Reconciliation walks User IDs before Group IDs. Only the Group transition
// may carry an empty boundary; an empty request starts User without a token.
type managedReconcilePosition struct {
	resourceType string
	after        string
}

const (
	managedReconcileCursorPayloadBytes = 1 + 1 + 22
	managedReconcileCursorBytes        = managedReconcileCursorPayloadBytes + sha256.Size
	managedReconcileCursorLength       = 75
	managedReconcileCursorDomain       = "scim-postgres/managed-connection-reconcile-next-page/v1\x00"
)

func encodeManagedReconcileCursor(scope scim.ConnectionScope, selector scim.ConnectionReconcileRequest, configuration string, limits scim.Limits, position managedReconcilePosition, key [32]byte) string {
	if !managedReconcileCursorBindingValid(scope, selector, configuration, limits, key) || !managedReconcilePositionValid(position) ||
		(selector.Mode == scim.ConnectionReconcileApply && position.resourceType != "User") {
		return ""
	}
	var cursor [managedReconcileCursorBytes]byte
	cursor[0], cursor[1] = 1, 1
	if position.resourceType == "Group" {
		cursor[1] = 2
	}
	copy(cursor[2:managedReconcileCursorPayloadBytes], position.after)
	digest := managedReconcileCursorDigest(scope, selector, configuration, limits, cursor[:managedReconcileCursorPayloadBytes], key)
	copy(cursor[managedReconcileCursorPayloadBytes:], digest[:])
	return base64.RawURLEncoding.EncodeToString(cursor[:])
}

func decodeManagedReconcileCursor(scope scim.ConnectionScope, selector scim.ConnectionReconcileRequest, configuration string, limits scim.Limits, key [32]byte) (managedReconcilePosition, bool) {
	if !managedReconcileCursorBindingValid(scope, selector, configuration, limits, key) {
		return managedReconcilePosition{}, false
	}
	raw := selector.Cursor
	if raw == "" {
		return managedReconcilePosition{resourceType: "User"}, true
	}
	if len(raw) != managedReconcileCursorLength {
		return managedReconcilePosition{}, false
	}
	var cursor [managedReconcileCursorBytes]byte
	n, err := base64.RawURLEncoding.Strict().Decode(cursor[:], []byte(raw))
	if err != nil || n != len(cursor) || cursor[0] != 1 || base64.RawURLEncoding.EncodeToString(cursor[:]) != raw {
		return managedReconcilePosition{}, false
	}
	digest := managedReconcileCursorDigest(scope, selector, configuration, limits, cursor[:managedReconcileCursorPayloadBytes], key)
	if !hmac.Equal(cursor[managedReconcileCursorPayloadBytes:], digest[:]) {
		return managedReconcilePosition{}, false
	}
	position := managedReconcilePosition{after: string(cursor[2:managedReconcileCursorPayloadBytes])}
	switch cursor[1] {
	case 1:
		position.resourceType = "User"
	case 2:
		position.resourceType = "Group"
		var boundary [22]byte
		copy(boundary[:], cursor[2:managedReconcileCursorPayloadBytes])
		if boundary == ([22]byte{}) {
			position.after = ""
		}
	default:
		return managedReconcilePosition{}, false
	}
	if !managedReconcilePositionValid(position) || (selector.Mode == scim.ConnectionReconcileApply && position.resourceType != "User") {
		return managedReconcilePosition{}, false
	}
	return position, true
}

func managedReconcilePositionValid(position managedReconcilePosition) bool {
	if position.resourceType != "User" && position.resourceType != "Group" {
		return false
	}
	if position.resourceType == "Group" && position.after == "" {
		return true
	}
	_, err := identity.ParseSubjectID(position.after)
	return err == nil
}

func managedReconcileCursorBindingValid(scope scim.ConnectionScope, selector scim.ConnectionReconcileRequest, configuration string, limits scim.Limits, key [32]byte) bool {
	if key == ([32]byte{}) || selector.Validate(limits) != nil ||
		(selector.Mode == scim.ConnectionReconcileApply && selector.Limit != 1) ||
		scope.ProviderConnectionID != selector.ConnectionID || !configuredID(string(scope.ProviderID)) ||
		!boundedASCII(configuration, 1, 128) || limits.StringBytes < managedReconcileCursorLength {
		return false
	}
	for _, id := range [...]string{string(scope.TenantID), string(scope.OrganizationID)} {
		if _, err := identity.ParseSubjectID(id); err != nil {
			return false
		}
	}
	return true
}

func managedReconcileCursorDigest(scope scim.ConnectionScope, selector scim.ConnectionReconcileRequest, configuration string, limits scim.Limits, payload []byte, key [32]byte) [32]byte {
	// Canonical JSON frames the variable provider/configuration and all effective
	// limits without concatenation aliases. The binding is not permission or a
	// snapshot-freshness witness; the native owner must recheck both separately.
	binding, _ := json.Marshal(struct {
		Scope         scim.ConnectionScope
		Version       uint64
		Mode          scim.ConnectionReconcileMode
		Limit         uint16
		Configuration string
		Limits        scim.Limits
	}{scope, selector.ExpectedVersion, selector.Mode, selector.Limit, configuration, limits})
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte(managedReconcileCursorDomain))
	_, _ = mac.Write(binding)
	_, _ = mac.Write(payload)
	var digest [32]byte
	copy(digest[:], mac.Sum(nil))
	return digest
}
