package scimpostgres

import (
	"bytes"
	"context"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
)

const managedReconcileInsertResultSQL = `INSERT INTO scim.connection_reconcile_results
 (tenant_id,organization_id,provider_id,connection_id,purpose,command_id,fingerprint,generation,result_wire)
 VALUES($1,$2,$3,$4,'identity.scim.connection-reconcile',decode(translate($5,'-_','+/')||'==','base64'),$6,$7::numeric,$8)`

// Every lookup fixes the complete original connection partition and exact
// command primary key. Result bytes are bounded before leaving storage.
const managedReconcileReadResultSQL = `SELECT fingerprint,generation::text,CASE WHEN octet_length(result_wire) BETWEEN 1 AND 4096 THEN result_wire END
 FROM scim.connection_reconcile_results
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4
 AND purpose='identity.scim.connection-reconcile' AND command_id=decode(translate($5,'-_','+/')||'==','base64')`

const managedReconcileCommittedResultSQL = `SELECT r.fingerprint,r.generation::text,CASE WHEN octet_length(r.result_wire) BETWEEN 1 AND 4096 THEN r.result_wire END
 FROM scim.connection_reconcile_results r JOIN identity.commands j USING(tenant_id,purpose,command_id)
 JOIN identity.identity_command_id_claims c ON c.command_id=j.command_id AND c.tenant_id=j.tenant_id AND c.purpose=j.purpose
 WHERE r.tenant_id=$1 AND r.organization_id=$2 AND r.provider_id=$3 AND r.connection_id=$4
 AND r.purpose='identity.scim.connection-reconcile' AND r.command_id=decode(translate($5,'-_','+/')||'==','base64')
 AND j.state='committed' AND NOT c.retired AND c.fingerprint=r.fingerprint`

func (p *managedReconcilePhase) resultArguments() []any {
	return []any{string(p.input.Scope.TenantID), string(p.input.Scope.OrganizationID), string(p.input.Scope.ProviderID), string(p.input.Scope.ProviderConnectionID), string(p.input.CommandID)}
}

func (p *managedReconcilePhase) resultBinding(fingerprint [32]byte) managedReconcileResultBinding {
	return managedReconcileResultBinding{CommandID: p.input.CommandID, Fingerprint: fingerprint, Scope: p.input.Scope, Selector: p.input.Selector, Configuration: p.input.Configuration, Limits: p.input.Limits}
}

func (p *managedReconcilePhase) storeResult(ctx context.Context, w kernel.Work, result scim.ConnectionReconcileResult) error {
	binding, fingerprint, generation, err := w.FeatureCommandIdentity(p)
	if err != nil || binding != p.binding(p.input) || fingerprint == ([32]byte{}) || generation == 0 {
		return identity.ForbiddenError{}
	}
	wire, err := encodeManagedReconcileResult(p.resultBinding(fingerprint), result)
	if err != nil {
		return err
	}
	args := append(p.resultArguments(), fingerprint[:], strconv.FormatUint(generation, 10), wire)
	count, err := w.Exec(ctx, managedReconcileInsertResultSQL, args...)
	if err != nil {
		return err
	}
	if count != 1 {
		return identity.ConflictError{}
	}
	if err := w.StageSCIMManagedReconcileDryRunResult(p, wire); err != nil {
		return err
	}
	p.fingerprint, p.generation, p.result, p.resultWire = fingerprint, generation, result, wire
	return nil
}

func (p *managedReconcilePhase) confirmResult(ctx context.Context, w kernel.Work) error {
	rows, err := w.Query(ctx, managedReconcileReadResultSQL, p.resultArguments()...)
	if err != nil {
		return err
	}
	var fingerprint, wire []byte
	var generation string
	if !rows.Next() || rows.Scan(&fingerprint, &generation, &wire) != nil || rows.Next() || rows.Err() != nil {
		rows.Close()
		return identity.UnavailableError{}
	}
	rows.Close()
	if !bytes.Equal(fingerprint, p.fingerprint[:]) || generation != strconv.FormatUint(p.generation, 10) || !bytes.Equal(wire, p.resultWire) {
		return identity.ForbiddenError{}
	}
	if _, err := decodeManagedReconcileResult(p.resultBinding(p.fingerprint), wire); err != nil {
		return err
	}
	return w.ConfirmSCIMManagedReconcileDryRunResult(p, wire)
}

func (p *managedReconcilePhase) readCommittedResult(ctx context.Context) (scim.ConnectionReconcileResult, error) {
	// The coordinator has already verified the original feature's committed
	// receipt. The retained original claim, not the journal row, owns its fingerprint
	// (identity/postgres claims_schema.go); retain that exact tuple and the
	// native codec's complete original scope/selector binding on disclosure.
	var fingerprint, wire []byte
	var generation string
	if err := p.service.pool.Raw().QueryRow(ctx, managedReconcileCommittedResultSQL, p.resultArguments()...).Scan(&fingerprint, &generation, &wire); err != nil {
		return scim.ConnectionReconcileResult{}, managedConnectionReadError(ctx, err)
	}
	g, err := strconv.ParseUint(generation, 10, 64)
	if err != nil || g == 0 || len(fingerprint) != 32 {
		return scim.ConnectionReconcileResult{}, identity.UnavailableError{}
	}
	return decodeManagedReconcileResult(p.resultBinding([32]byte(fingerprint)), wire)
}

func (p *managedReconcilePhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, feature, lifecycle, err := w.FeatureScope(p)
	if err != nil || b != p.binding(p.input) || feature != p.registration() || lifecycle != (kernel.LifecyclePlan{}) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	original, fingerprint, err := w.SCIMManagedReconcileDryRunCommandIdentity(p)
	if err != nil || original != b || fingerprint == ([32]byte{}) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, managedReconcileReadResultSQL, p.resultArguments()...)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return kernel.RecoveryUnknown, identity.UnavailableError{}
		}
		return kernel.RecoveryNotCommitted, nil
	}
	var retained, wire []byte
	var generation string
	if rows.Scan(&retained, &generation, &wire) != nil || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	rows.Close()
	g, err := strconv.ParseUint(generation, 10, 64)
	if err != nil || g == 0 || !bytes.Equal(retained, fingerprint[:]) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	if _, err := decodeManagedReconcileResult(p.resultBinding(fingerprint), wire); err != nil {
		return kernel.RecoveryUnknown, err
	}
	return kernel.RecoveryCommitted, nil
}
