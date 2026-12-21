# Closed connection lifecycle

`scim.ConnectionService` is the storage-neutral eight-operation contract for
organization/provider-owned managed connections. It uses typed root requests
and results, not a generic mutation. The existing deletion and reconciliation
selectors retain their exact shape and serialized custody.

The selected native adapter is request-scoped. It borrows actual administrator
authentication, never a cached permission or caller-supplied actor. Existing
native methods still own authentication, permission, original command/retry
binding, audit, protected effects and final disclosure. No new journal,
transaction, token generator or authorization owner is introduced.

Seven operations use the existing native administrator-bearer methods. Rotation
and token revocation require the exact command prepared by those native owners;
the closed interface does not add preparation methods. Create and update use
the existing typed client retry key. Deletion returns local denial and its
original cascade state, not an assertion that cleanup has finished.

Reconciliation is separately selected through the existing native cookie
reconciler and its actual cookie authentication, stored synchronizer and original
request key. The reconciler must belong to the same native service and tenant.
It may select only its existing dry-run or one-membership-withdrawal profile;
the adapter cannot turn inspection into Apply. A bearer-only adapter rejects
reconciliation without falling back to another transport. HTTP origin, CSRF
transport policy and rate admission remain the caller's existing responsibilities.

Create and rotate results carry a reveal-once bearer only on the invocation
that proves its own original commit. `TokenID` is the native-reported nonsecret
identity for that issuance; metadata-only retries return neither field. Both
result types refuse implicit JSON export and redact formatting. A transport
must make its existing explicit authorized response projection.

The adapter owns no pool, service or background lifetime. Do not retain it past
the transport request that supplied its credentials; retries construct a new
adapter from the retry's actual current authentication. Every native invocation
still checks current authority and context deadlines. This is additive public
composition, not full SCIM interoperability, general reconciliation, or a new
HTTP endpoint.
