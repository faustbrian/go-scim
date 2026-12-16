package scimpostgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

// These values come from the original authenticated native command, not from
// caller-selected result fields. The codec grants no admission or permission.
type managedReconcileResultBinding struct {
	CommandID     identity.CommandID
	Fingerprint   [32]byte
	Scope         scim.ConnectionScope
	Selector      scim.ConnectionReconcileRequest
	Configuration string
	Limits        scim.Limits
}

// Root Limits bounds every integer and both configuration identifiers are at
// most 128 bytes. Hashing the bounded original cursor keeps this fixed result
// frame below 4096 bytes even when that cursor fills the root StringBytes limit.
const managedReconcileResultMaximumBytes = 4096

type managedReconcileResultBindingFrame struct {
	CommandID         identity.CommandID
	Fingerprint       [32]byte
	Scope             scim.ConnectionScope
	ConnectionVersion uint64
	Mode              scim.ConnectionReconcileMode
	Limit             uint16
	CursorDigest      [32]byte
	CursorBytes       uint32
	Configuration     string
	Limits            scim.Limits
}

// Only finalized dry-run facts are retained. The unresolved-original cursor is
// deliberately not representable: the coordinator must recover that original
// outcome rather than seal uncertainty as a successful observation.
type managedReconcileResultFrame struct {
	Version    uint8
	Binding    managedReconcileResultBindingFrame
	Examined   uint32
	Counts     scim.ConnectionReconcileCounts
	NextCursor string
}

func encodeManagedReconcileResult(binding managedReconcileResultBinding, result scim.ConnectionReconcileResult) ([]byte, error) {
	original, ok := managedReconcileResultOriginalFrame(binding)
	if !ok || !managedReconcileFinalizedResultValid(binding, result) {
		return nil, identity.UnavailableError{}
	}
	wire, err := json.Marshal(managedReconcileResultFrame{
		Version: 1, Binding: original, Examined: result.Examined, Counts: result.Counts, NextCursor: result.NextCursor,
	})
	if err != nil || len(wire) > managedReconcileResultMaximumBytes {
		return nil, identity.UnavailableError{}
	}
	return wire, nil
}

func decodeManagedReconcileResult(binding managedReconcileResultBinding, wire []byte) (scim.ConnectionReconcileResult, error) {
	original, ok := managedReconcileResultOriginalFrame(binding)
	if !ok || len(wire) == 0 || len(wire) > managedReconcileResultMaximumBytes {
		return scim.ConnectionReconcileResult{}, identity.UnavailableError{}
	}
	var frame managedReconcileResultFrame
	if json.Unmarshal(wire, &frame) != nil || frame.Version != 1 || frame.Binding != original {
		return scim.ConnectionReconcileResult{}, identity.UnavailableError{}
	}
	// This rejects unknown or duplicate fields, alternate casing, whitespace,
	// escaped aliases and trailing data. It is not authentication: the native
	// owner must verify the command-owned durable provenance before disclosure.
	canonical, err := json.Marshal(frame)
	if err != nil || !bytes.Equal(canonical, wire) {
		return scim.ConnectionReconcileResult{}, identity.UnavailableError{}
	}
	result := scim.ConnectionReconcileResult{
		Scope: binding.Scope, ConnectionVersion: binding.Selector.ExpectedVersion, Mode: binding.Selector.Mode,
		Examined: frame.Examined, Counts: frame.Counts, NextCursor: frame.NextCursor,
	}
	if !managedReconcileFinalizedResultValid(binding, result) {
		return scim.ConnectionReconcileResult{}, identity.UnavailableError{}
	}
	return result, nil
}

func managedReconcileResultOriginalFrame(binding managedReconcileResultBinding) (managedReconcileResultBindingFrame, bool) {
	if _, err := identity.ParseCommandID(string(binding.CommandID)); err != nil {
		return managedReconcileResultBindingFrame{}, false
	}
	if binding.Fingerprint == ([32]byte{}) ||
		binding.Selector.Mode != scim.ConnectionReconcileDryRun || binding.Selector.Validate(binding.Limits) != nil ||
		!configuredID(string(binding.Scope.ProviderID)) || !boundedASCII(binding.Configuration, 1, 128) {
		return managedReconcileResultBindingFrame{}, false
	}
	attribution := scim.ConnectionReconcileResult{
		Scope: binding.Scope, ConnectionVersion: binding.Selector.ExpectedVersion, Mode: binding.Selector.Mode,
	}
	if attribution.Validate(binding.Selector, binding.Limits) != nil {
		return managedReconcileResultBindingFrame{}, false
	}
	cursorBytes, err := boundedUint32(len(binding.Selector.Cursor))
	if err != nil {
		return managedReconcileResultBindingFrame{}, false
	}
	return managedReconcileResultBindingFrame{
		CommandID: binding.CommandID, Fingerprint: binding.Fingerprint,
		Scope: binding.Scope, ConnectionVersion: binding.Selector.ExpectedVersion, Mode: binding.Selector.Mode, Limit: binding.Selector.Limit,
		CursorDigest: sha256.Sum256([]byte(binding.Selector.Cursor)), CursorBytes: cursorBytes,
		Configuration: binding.Configuration, Limits: binding.Limits,
	}, true
}

func managedReconcileFinalizedResultValid(binding managedReconcileResultBinding, result scim.ConnectionReconcileResult) bool {
	if result.Validate(binding.Selector, binding.Limits) != nil || result.Scope != binding.Scope || result.ReconciliationCursor != "" {
		return false
	}
	if result.NextCursor == "" {
		return true
	}
	if result.NextCursor == binding.Selector.Cursor || len(result.NextCursor) != managedReconcileCursorLength {
		return false
	}
	// Preserve only the native cursor codec's closed, credential-free wire
	// shape. Its MAC and current disclosure authority retain their native owners.
	var cursor [managedReconcileCursorBytes]byte
	n, err := base64.RawURLEncoding.Strict().Decode(cursor[:], []byte(result.NextCursor))
	if err != nil || n != len(cursor) || cursor[0] != 1 || base64.RawURLEncoding.EncodeToString(cursor[:]) != result.NextCursor {
		return false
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
		return false
	}
	return managedReconcilePositionValid(position)
}
