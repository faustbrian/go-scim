//go:build integration

package scimpostgres

import (
	"context"
	"fmt"
	"net"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// The earlier lost-ack test retries the child beneath a retained acknowledged
// parent. This witness deliberately discards that runtime parent and re-enters
// the original request-key owner after the real child COMMIT reply is lost.
func TestManagedReconcileWithdrawalNativeLostCommitReplaysOriginalParentAndChild(t *testing.T) {
	for _, deleted := range []bool{false, true} {
		for _, otherSource := range []bool{false, true} {
			t.Run(fmt.Sprintf("deleted=%t/other-source=%t", deleted, otherSource), func(t *testing.T) {
				fixture := newManagedReconcileWithdrawalNativeFixture(t, deleted, otherSource)
				prepared, original := fixture.prepare(t)
				parentBefore := managedReconcileWithdrawalCommittedParentSnapshot(t, fixture, original)
				fault := new(nativeCommitFault)
				uncertain := managedRotationOnPool(t, fixture.f, fixture.service, func(config *database.PoolConfig) error {
					config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
						connection, err := fault.dial(ctx, network, address)
						if err != nil {
							return nil, err
						}
						return &managedReconcileWithdrawalCommitFaultConn{connection.(*nativeFaultConn)}, nil
					}
					return nil
				})
				// Borrow only the controlled connection transport for this later
				// child Work; the preparation and all custody came from real owners.
				faultedParent := *prepared.parent
				faultedParent.service = uncertain
				child, err := newManagedReconcileWithdrawalPhase(&faultedParent, original)
				if err != nil {
					t.Fatal(err)
				}
				unknown, err := child.execute(fixture.f.ctx)
				if err == nil || !fault.hit.Load() || unknown.Outcome != identity.CommitOutcomeUnknown ||
					unknown.Binding.CommandID != original.CommandID || unknown.Binding.CorrelationID != string(original.ParentID) {
					t.Fatal("lost actual child COMMIT acknowledgement did not preserve the exact unknown native child", unknown.Outcome, err)
				}
				committedChild := fixture.requireCommitted(t, original)
				if managedReconcileWithdrawalCommittedParentSnapshot(t, fixture, original) != parentBefore {
					t.Fatal("child commit changed the original protected parent command")
				}

				configuration, writes := fixture.service.config, fixture.service.writer().config
				configuration.Writes = &writes
				restarted, err := NewManagedConnectionService(fixture.f.pool, configuration)
				if err != nil {
					t.Fatal("reconstruct actual native service without the original participant", err)
				}
				replay := fixture
				replay.service = restarted
				replay.cookie = &managedCookieAuthority{token: fixture.cookie.token, keys: append([]session.CSRFKey(nil), fixture.cookie.keys...)}
				var firstReceipt identity.CommandResult
				for attempt := range 2 {
					resumed, retained := replay.prepare(t)
					if resumed.parent == prepared.parent || !reflect.DeepEqual(retained, original) ||
						resumed.parent.fingerprint != prepared.parent.fingerprint || resumed.parent.generation != prepared.parent.generation {
						t.Fatal("original-key recovery replaced, refreshed or reused runtime parent/child custody", attempt)
					}
					if managedReconcileWithdrawalCommittedParentSnapshot(t, replay, retained) != parentBefore || replay.requireCommitted(t, retained) != committedChild {
						t.Fatal("recovering the original parent changed an already committed native effect", attempt)
					}
					recoveredChild, err := newManagedReconcileWithdrawalPhase(resumed.parent, retained)
					if err != nil {
						t.Fatal(err)
					}
					receipt, err := recoveredChild.execute(fixture.f.ctx)
					if err != nil || receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted ||
						receipt.Binding.CommandID != original.CommandID || receipt.Binding.CorrelationID != string(original.ParentID) ||
						receipt.Feature == nil || receipt.Feature.BeforeVersion != original.ContributionVersion || receipt.Feature.AfterVersion != original.ContributionVersion+1 {
						t.Fatal("native original-key recovery did not disclose the exact committed child receipt", attempt, err)
					}
					if attempt == 0 {
						firstReceipt = receipt
					} else if !reflect.DeepEqual(receipt, firstReceipt) {
						t.Fatal("repeated original-key recovery changed the committed receipt")
					}
					if managedReconcileWithdrawalCommittedParentSnapshot(t, replay, retained) != parentBefore || replay.requireCommitted(t, retained) != committedChild {
						t.Fatal("original-key replay repeated a withdrawal, audit, command or source effect", attempt)
					}
				}
			})
		}
	}
}

func managedReconcileWithdrawalCommittedParentSnapshot(t *testing.T, fixture managedReconcileWithdrawalNativeFixture, original managedReconcileWithdrawalInput) string {
	t.Helper()
	var count int
	var snapshot string
	if err := fixture.f.pool.Raw().QueryRow(fixture.f.ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose=$2),
 (SELECT to_jsonb(c)::text FROM identity.commands c WHERE tenant_id=$1 AND purpose=$2
  AND command_id=decode(translate($3,'-_','+/')||'==','base64') AND state='committed')`,
		string(original.Scope.TenantID), managedReconcileApplyRegistration().Operation.OperationID, string(original.ParentID)).Scan(&count, &snapshot); err != nil || count != 1 || snapshot == "" {
		t.Fatal("expected exactly the original protected committed parent command", count, err)
	}
	return snapshot
}
