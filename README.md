# go-scim

`ParseBulkWithSchemas(body, BulkSchemaConfig{UserExtensions: users,
GroupExtensions: groups}, policy, limits)` keeps extension paths and declared
reference slots resource-specific through planning and `ResolveOperation`.
It copies validated descriptors and performs no authorization or execution.
The original `ParseBulk` keeps its shared-descriptor behavior for compatibility.
For fresh address-aware Bulk, explicitly set
`BulkSchemaConfig{UserCoreProfile: BulkUserAddressesV1}` and execute User children
with `ExecuteBulkChildWithProfile(..., BulkUserAddressesV1)`. Zero/default core
selection and `ExecuteBulkChild` keep the original pre-addresses semantics.
Native callers must retain the selected version with original request custody;
the PostgreSQL adapter offers `BulkService.WithUserAddresses()` for that purpose.
For fresh address-and-employment Bulk, select `BulkUserEmploymentV1` in both
planning and `ExecuteBulkChildWithProfile`. This fixed core adds `title` and
`userType`; it does not widen either earlier selector or inherit future ordinary
User attributes. The native adapter retains it with `WithUserEmployment()`.

Storage-neutral, HTTP-independent SCIM 2.0 **Users and Groups protocol profiles**, targeting
Go 1.27. This is an unreleased implementation, not a turnkey provisioning backend,
verified release, or completion of the wider SCIM unit. The optional
[PostgreSQL adapter](postgres/README.md) selects configured, authorized discovery
and Users create/get/replace/PATCH/delete/list/search through the actual identity
and authority owners. Its separately selected native Groups service provides
directory CRUD/query, typed same-connection member references and original retry
recovery without changing the default Users service. Organization reconciliation,
global deprovisioning and native connection management remain separate work.
The optional [organization mapping module](organization/README.md) selects
exact configured Group/User edges for the SSO-owned native reconciliation
workflow; it does not infer team roles or change global accounts.

`TokenID` identifies one exact managed bearer generation, not its secret or
permission. `ParseTokenID` validates its canonical nonzero 128-bit spelling.
`TokenRevocation` distinguishes revoked, already revoked, propagation pending
and unknown outcomes; zero is invalid. The optional native adapter selects
individual managed bearer revocation without deleting the connection or its
directory contributions; see [managed provisioning](postgres/README.md#managed-connection-provisioning).

The closed [connection lifecycle](docs/connection-service.md) exposes all eight
typed administrative operations through `ConnectionService`. Its opt-in native
adapter binds current request authentication and preserves existing operation
owners; cookie reconciliation requires a separate explicit selection.

`ConnectionUpdateResult` contains only the original redacted connection
successor. The native adapter's keyed `ConnectionUpdate` can enable or disable
the optional `displayName` mapping for subsequent provisioning with the same
bearer; it retains required `userName` and enforced `RemoveMembership`.

## Durable command admission

The service proposes a random `WriteIntent.CommandID`, but `Store.Prepare` owns
the authoritative original command used by both fresh execution and replay.
A durable request-key owner may allocate a different valid server command;
the protocol carries that returned ID into Commit/Abort rather than requiring
an alias or second journal. The request cannot choose either server identity.
Prepared admission must echo the exact scope, operation, target, precondition,
canonical request and current lookup key. For a recovered headerless DELETE,
the current lookup key may differ from the original command's absent header;
it is correlation, not a replacement command. Fresh connection evidence must
retain its original fields and validity deadline. Malformed or substituted
admission denies before mapping, mutation or unsafe cleanup. This is protocol
composition support, not proof of a native provisioning implementation.

Durable admission may also supply `PreparedWrite.CreateMetadata` with the
original server ID, strong version and creation/modification timestamps. It is
validated and copied before mapping, with timestamps normalized to UTC without
changing their instants. UTC years must be 1 through 9999. It is used only for
fresh create and never
accepted in client JSON. All writable attributes still come through the same
schema and mapping pipeline. Nil retains legacy metadata generation; replay
uses its original committed result. The exact final resource comparison is
unchanged: a Store cannot replace the attempted resource after mutation.

For replace/PATCH, `PreparedWrite.UpdateMetadata` can retain the original
version and modification time alongside the detached original `Current`.
Resource ID and creation time still come only from that snapshot. The protocol
copies and UTC-normalizes metadata before mapping, rejects backward time or a
reused version for a changed resource, and preserves no-op PATCH metadata.
Nil keeps existing generation; replay still uses the original result. This is
not durable storage, CAS or permission to renew connection authority.

## Selected profile

`NewUsersService(Config)` constructs one immutable runtime/discovery snapshot.
`UsersService.Execute(context.Context, Request)` authenticates an opaque bearer,
authorizes the resulting organization/provider connection, and executes:

- ServiceProviderConfig, Schema and ResourceType document/collection discovery;
- User create, get, replace, atomic PATCH and delete followed by absence;
- deterministic, bounded GET-list and POST-search at the protocol operations
  corresponding to `.search` and `Users/.search`;
- typed, redacted RFC Error envelopes, strong opaque ETags and required exact
  `If-Match` preconditions for replace, PATCH and delete.

The fixed User schema supports `userName`, `title`, `userType`, `name` (formatted, familyName,
givenName, middleName, honorificPrefix and honorificSuffix), `displayName`,
`active`, `emails` and `phoneNumbers` (value, type, primary and display), and
`addresses` (formatted, streetAddress, locality, region, postalCode, country,
type and primary), plus common `schemas`, `externalId`, server `id` and `meta`.
Address countries use the optional alpha-2 format; values remain projection
data, not verified addresses or identity authority. Other optional core User attributes are not
part of this selected schema and are rejected, not silently discarded.
Configured optional extensions are published with their exact schema descriptors.

Core usernames retain their original spelling and IDs while comparison uses
the versioned RFC 8265 UsernameCaseMapped/Unicode 17 profile. Stores must use
`UsernameComparisonKey` and `UsernameComparisonProfile` for scoped atomic
uniqueness; see the profile's preparation and index-upgrade contract below.

`NewUsersService` remains Users-only. The additive
[`NewGroupsService(GroupsConfig)` profile](docs/groups-profile.md) supports Group
discovery, CRUD, atomic PATCH, bounded list/filter/sort/page and `Groups/.search`
with distinct `GroupStore` and `GroupMapper` contracts. Group membership references
cannot select another connection or treat a User projection as a Group.

[`NewCombinedService(CombinedConfig)`](docs/combined-profile.md) selects both
existing typed resource owners through one public `Execute` surface. Its shared
Schemas/ResourceTypes discovery describes both actual profiles and their exact
optional extensions under one authority, limits, URL and clock configuration.
Identical shared schema IDs are listed once; conflicting descriptors and
unencodable combined collections fail construction. Existing single-resource
constructors retain their own discovery and behavior.

`CombinedService.ExecuteAdmittedDiscovery(ctx, request, gate)` separately selects
only `SchemasList`, `SchemaGet`, `ResourceTypesList` and `ResourceTypeGet` from
that same combined catalog. Current bearer/operation authority and bounded
profile validation precede one required synchronous gate, before catalog lookup
or disclosure. The profile rejects bodies, queries, conditional versions and
client idempotency keys. Collections have no target; document targets are literal
schema URNs or safe resource-type IDs. Structurally valid unknown IDs consume
admission before 404, and lookup remains case-sensitive. Existing extension
deduplication, RFC envelopes, catalog bounds, original deadlines, redacted
denial/retry and descendant-context reentry/final disclosure fences apply.
The gate must honor its context, retain no invocation or detached work and invoke
no protocol execution. This selection adds no authority, resource read, quota
engine, native storage or HTTP route. Ordinary discovery, ServiceProviderConfig,
Bulk and sibling admission selections remain unchanged.

To describe an opt-in no-Bulk surface, construct
`NewServiceProviderCapabilities(selectedOperations...)` from the mounted
resource and catalog operations. Pass that profile to
`CombinedService.ExecuteAdmittedServiceProviderConfig(ctx, request, profile, gate)`.
The result uses the effective page limit and optional documentation URI from
the same service, and reports PATCH, filter/sort and ETag support only for
the selected resource operations. The response advertises the accepted
Bearer scheme, with Bulk and password changes disabled. This read uses current
connection authority and one bounded admission; mounting routes and accepting
credentials remain the caller's responsibility. Legacy ordinary and Bulk
discovery are unchanged.

For a mounted Group-only Bulk executor, use
`NewServiceProviderCapabilitiesWithGroupBulk(effectiveBulkPolicy, selectedOperations...)`
with exactly one `Bulk` operation in that same mounted selection, then pass the
profile to the same admitted ServiceProviderConfig read. The policy is copied
and validated against the native Bulk bounds. The response advertises its
effective operation and payload limits, including PATCH and ETags for Group
children; filter/sort still require selected list or Search operations.
`GroupBulkPolicy()` returns a copy of that policy, or zero for a no-Bulk
selection. This opt-in neither mounts nor executes Bulk, adds authority, nor
claims User or mixed-resource Bulk support. The original constructor continues
to reject `Bulk`, and default discovery remains unchanged.

Combined root `.search` is available only with an explicit `RootSnapshotter`
owning one complete bounded mixed User/Group transaction or immutable view.
The same public Execute surface performs schema-aware filtering, sorting,
projection and exact pagination; it never stitches separate store snapshots.
Configurations without that read owner retain 501. See the
[root snapshot contract](docs/combined-profile.md#one-mixed-resource-root-snapshot).

`CombinedService.ExecuteAdmittedSearch(ctx, request, gate)` separately selects
only root `Search`. Current bearer/operation authority, bounded SearchRequest
decoding and the existing typed mixed query plan precede its required gate,
invoked once before the single scoped `RootSnapshotter` read. The same original
deadlines, redacted denial/retry rules, descendant-context reentry and final
disclosure fences apply, including invalid calls here from the gate. The gate
must honor its context, retain no invocation or detached work and invoke no
protocol execution. It does not compose admitted User/Group searches or add a
native store, HTTP route, discovery or write. A missing root read owner retains
501; ordinary execution and typed admission selections remain unchanged.

Bulk, password/credential writes and connection lifecycle operations remain
unimplemented. Groups are absent from the Users service's ResourceTypes; ServiceProviderConfig
advertises Bulk and change-password as unsupported. Every password or
`returned: never` write is rejected at `DecideCredentialWrite` before mapping or
store admission. Reading, filtering, sorting or explicitly projecting those
attributes fails without revealing whether they exist.

The profile follows [RFC 7643](https://www.rfc-editor.org/rfc/rfc7643) and
[RFC 7644](https://www.rfc-editor.org/rfc/rfc7644) for the declared surface. It
makes no independent-client interoperability or full-conformance claim.

`ConnectionDeleteRequest` identifies an exact managed connection revision.
`ConnectionDeleteResult` carries the owning executor's cascade observation:
the exact ID and generation, local authority denial, and the cleanup status.
`Validate` checks the projection's shape, not authorization, durable admission,
or consumer closure. These types do not mount a route or execute deletion.

## Composition and authority

Supply concurrency-safe `Authenticator`, `Authorizer`, `Mapper` and `Store`
implementations. A request carries a credential, not an arbitrary principal,
connection, tenant, organization, permission Boolean or command ID.

Trusted composition can explicitly select
`UsersService.ExecuteAdmittedRead(ctx, request, gate)` for `UserGet` and
`UserList` only. A nonnil synchronous gate is required after the actual bearer
authentication and operation authorization, before any resource I/O. Bind any
authenticated client identity privately in that request-local gate; the
protocol's `Connection` is not actor authority. The gate consumes the original
remaining authority, request and parent deadlines without extending them. A nil
result allows the read; 403 and a bounded 429 with a positive retry delay are
normalized to redacted denials, and other failures become 503. Cancellation or
authority expiry during the gate overrides even its selected denial, and the
final disclosure fence remains in force. The gate must honor its context,
retain no invocation state and launch no detached work.

This selection does not add a rate engine, validate managed bearer storage,
implement HTTP routes, or enable search, Groups, discovery or writes. Ordinary
`Execute` and sibling services retain their existing behavior.

`UsersService.ExecuteAdmittedSearch(ctx, request, gate)` separately selects only
`UserSearch`. It uses the existing bounded `SearchRequest` body parser and
filter, sort, pagination and projection plan, then calls the required gate once
after current bearer/operation authority and before the scoped Store snapshot.
The same redacted denial/retry, original deadline and final disclosure fences
apply, including cancellation, expiry and protocol reentry through the gate's
context. It adds no query translation, mixed/Group search, HTTP route or write;
ordinary search and the Get/List admission selection remain unchanged.

`GroupsService.ExecuteAdmittedRead(ctx, request, gate)` separately selects
`GroupGet` and `GroupList` only, after current bearer authentication and
operation authorization and before GroupStore Get/snapshot or projection.
The same synchronous gate, original deadlines, redacted denial and final
disclosure rules apply. The gate must not invoke protocol execution. Calls to
this entry point, even invalid ones, and calls reaching the shared protocol
executor using its context or a descendant deny the whole guarded call even
when the gate ignores the nested denial. Other wrappers' preflight failures
and unrelated contexts are not policed by this fence. Filter, sort, pagination,
exact snapshot totals and Group projection/version semantics are unchanged.
This entry point does not select Group search, writes, discovery, a credential
verifier, a quota owner, storage or HTTP routes. Ordinary Group execution and
the separate User admission selections are unchanged.

`GroupsService.ExecuteAdmittedSearch(ctx, request, gate)` separately selects
only `GroupSearch`. Existing bounded `SearchRequest` parsing and Group
filter/sort/page/projection validation precede the required gate, after current
bearer/operation authority and before the existing scoped Group snapshot.
The same original deadlines, redacted denial/retry metadata, descendant-context
reentry and final disclosure fences apply, including invalid calls to this
entry point from the gate. The gate must honor its context, retain no invocation
or detached work and invoke no protocol execution. No query translation, mixed
or User search, HTTP route, discovery or write is selected; ordinary execution
and admitted Get/List remain unchanged.

`GroupsService.ExecuteAdmittedCreate(ctx, request, gate)` separately selects
`GroupCreate` only. Current bearer/operation authority and existing bounded
Group schema, member, target and query validation precede its once-per-attempt
gate, including retries. Mapping, command allocation and GroupStore admission
follow only an allowed, still-current result. The same original deadlines,
redacted denials, descendant-context reentry and late-result disclosure fences
apply, including invalid calls to this entry point from the gate. The gate
must honor its context, retain no invocation state and start no detached work.
Canonical Store commands, replay, typed member integrity within the exact
connection and atomic write authority remain unchanged. This selection adds
no credential verifier, quota owner, storage, HTTP route or other Group write;
ordinary execution and separate User and Group-read selections are unchanged.

`GroupsService.ExecuteAdmittedReplace(ctx, request, gate)` separately selects
only `GroupReplace`. Current bearer/operation authority and existing bounded
target, required strong `If-Match`, complete Group replacement, schema/member
and query checks precede its once-per-attempt gate, including retries. Omitted
writable fields and members retain replacement semantics, not PATCH merging.
No command allocation, mapping or GroupStore admission precedes an allowed,
still-current result. Canonical input, Store-owned original command/replay,
exact-connection typed member integrity and atomic conditional write authority
remain unchanged; admission grants none of that authority. Original deadlines,
redacted denials, descendant-context reentry and late-result disclosure fences
match admitted Group Create, including invalid calls to this entry point from
the gate. The gate must honor its context, retain no invocation state and start
no detached work. This selection adds no credential verifier, quota owner,
storage, HTTP route or public HTTP `Idempotency-Key` extension. Ordinary execution
and other operation selections are unchanged.

`GroupsService.ExecuteAdmittedPatch(ctx, request, gate)` separately selects
only `GroupPatch`. Current bearer/operation authority and the existing bounded
target, required strong `If-Match`, Group PatchOp/schema and query checks precede
its once-per-attempt gate, including retries. No command allocation, mapping or
GroupStore admission precedes an allowed, still-current result. The complete
ordered patch, canonical input, Store-owned original command/replay, no-op
metadata, exact-connection typed member integrity and atomic conditional write
authority remain unchanged; admission grants none of that authority. Stateful
member validation still belongs to the existing protocol and Store boundaries.
Original deadlines, redacted denials, descendant-context reentry and late-result
disclosure fences match admitted Group Replace, including invalid calls to this
entry point from the gate. The gate must honor its context, retain no invocation
state and start no detached work. This selects no other operation, credential
verifier, quota owner, storage, HTTP route or public HTTP `Idempotency-Key`
extension. Ordinary execution and sibling selections are unchanged.

`GroupsService.ExecuteAdmittedDelete(ctx, request, gate)` separately selects
only `GroupDelete`. Current bearer/operation authority and the existing bounded
target, required strong `If-Match`, empty-body and query checks precede its
once-per-attempt gate, including retries. No command allocation or GroupStore
admission precedes an allowed, still-current result. State-dependent target and
precondition checks, atomic conditional deletion and original replay remain with
the existing protocol/Store path; admission grants none of that authority.
The canonical connection, target and original precondition retain headerless
recovery, with the existing optional `Request.IdempotencyKey` as an additional
lookup. Successful deletion and replay remain empty 204 responses, and unknown
outcomes never grant a new effect. Deletion touches only the owned Group
projection, not member Users, nested Groups or organization membership.
Original deadlines, redacted denials, descendant-context reentry and late-result
disclosure fences match admitted Group Patch, including invalid calls to this
entry point from the gate. The gate must honor its context, retain no invocation
state and start no detached work. This adds no credential verifier, quota owner,
storage, HTTP route or other operation; ordinary and sibling selections are
unchanged.

`UsersService.ExecuteAdmittedCreate(ctx, request, gate)` separately selects
`UserCreate` with a required synchronous trusted gate. Existing bounded JSON,
schema, target and query validation, actual bearer authentication and operation
authorization must pass before the gate runs. It runs once per valid authorized
attempt, including a retry, before mapping, server command allocation or Store
admission. The existing canonical write, idempotency and durable-owner command
remain unchanged; allowing admission does not grant write or replay authority.

The Create gate uses the same original deadlines and redacted denial rules as
admitted reads. Cancellation, exclusive authority expiry, panics and reentrant
protocol execution through its context fail closed before command effects.
The gate must not retain its context or start detached work. The final disclosure
fence still withholds a late result without rewriting a Store's committed outcome.
This entry point adds no limiter, native storage selection or HTTP route. It does
not select replacement, PATCH, delete, reads, Groups or Bulk, and ordinary
`Execute` retains its existing physical behavior.

`UsersService.ExecuteAdmittedDelete(ctx, request, gate)` separately selects
only `UserDelete`. Current bearer/operation authority and existing bounded
target, required strong `If-Match`, empty-body and query checks precede its
once-per-attempt gate. Actual state-dependent precondition checks, deletion,
unknown outcomes and headerless tombstone-backed replay stay with the existing
Store; admission does not grant or replace that authority. The same original
deadlines, normalized denials, reentry and late-result fences apply. Native
request-key behavior is unchanged. No HTTP transport is added, and this entry
point does not authorize the public HTTP `Idempotency-Key` extension.

`UsersService.ExecuteAdmittedPatch(ctx, request, gate)` separately selects
only `UserPatch`. Current bearer/operation authority and existing bounded
target, required strong `If-Match`, request/query and PatchOp checks precede
its once-per-attempt gate. The complete parsed patch and canonical request
continue unchanged through the existing Store's precondition, atomic CAS,
no-op metadata, failure/unknown outcome and replay rules. Admission grants none
of that authority. Original deadlines, normalized denials, descendant-context
reentry and late-result fences match admitted Create and Delete. No command,
mapping or resource I/O precedes an allowed, still-current gate result.
Ordinary execution and other selections are unchanged; no storage, HTTP route
or public HTTP `Idempotency-Key` extension is enabled by this entry point.

`UsersService.ExecuteAdmittedReplace(ctx, request, gate)` separately selects
only `UserReplace`. Current bearer/operation authority and the existing bounded
target, required strong `If-Match`, complete writable replacement and query
checks precede its once-per-attempt gate. Omitted writable fields retain the
existing replacement semantics, not PATCH merging. The normalized canonical
input, Store-owned original command, conditional CAS and replay stay unchanged;
admission grants none of that authority. Original deadlines, redacted denials,
descendant-context reentry and late-result fences match the other admitted
writes. No command, mapping or resource I/O precedes allowed current admission.
Ordinary execution and all other selectors are unchanged; no storage, HTTP
route or public HTTP `Idempotency-Key` extension is enabled.

```go
func CreateUser(ctx context.Context, service *scim.UsersService,
    credential authentication.BearerCredential) (scim.Response, error) {
    return service.Execute(ctx, scim.Request{
        Operation: scim.UserCreate,
        Credential: credential,
        ContentType: "application/scim+json",
        Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"bjensen"}`),
    })
}
```

This function assumes an already composed service with real authority and storage;
it does not provide those dependencies. The tests explicitly use trusted,
process-local boundary doubles. They are not production adapters or evidence of
identity, organization, token validation, database persistence or provisioning.

- **Authenticator** verifies a credential against current connection/token
  authority, including digest, expiry, revocation and tenant/org/provider scope.
  It preserves original read-began/valid-until metadata across cached copies and
  retries. Protected calls and disclosure expire at the earliest contributing
  authority/token deadline, never beyond twenty seconds from original read start.
- **Authorizer** evaluates current policy for that verified connection and exact
  operation/target. Errors, cancellation and panics deny without diagnostics.
- **Mapper** is a pure representation policy. It cannot persist, provision, grant
  memberships or take over accounts based on `externalId`.
- **Store** owns the single existing durable command/admission authority, scoped
  snapshots, atomic current-authority/ETag/uniqueness fencing, projection effects,
  audit attribution, replay and outcome recovery. `Prepare` returns detached
  state, never a held lock, transaction or callback engine. `Commit` must make
  the promised effects atomic. The protocol module provides no journal or
  successful-persistence substitute.

See the full Go documentation on `Store` and the
[profile decisions and limits](docs/users-profile.md) before implementing an
adapter. Do not infer database correctness from protocol tests.

### Managed connection metadata

`ParseConnectionID`, `ParseMappingPath`, `NewMappingSet`, and
`NewConnectionRecord` validate and detach the administrative data that an
owning connection store will persist and disclose. The tenant, organization,
and connection IDs must use the canonical nonzero 128-bit encoding. Mapping
paths resolve against declared readable User attributes; neither a mapping
nor its `Writable` flag grants permission. The record carries the selected
disposition but is not proof that any lifecycle can execute it.

`ConnectionRecord` is separate from the released `Connection` returned by an
`Authenticator`. It contains neither credential material nor authority
freshness, and these value constructors enable no management operations.

## Transport and integration

`Request`/`Response` do not depend on `net/http`. Transport composition owns actual
routes, raw/decoded streaming limits, TLS, header parsing, deadlines and writing
`*Error` with its `StatusCode()` and `application/scim+json`. It must expose no
Groups routes for a Users-only composition, or Users routes for a Groups-only
composition. No selected service exposes Bulk/connection-management routes.

`ParseBulk` is a protocol-only input boundary for a future native Bulk
adapter. Supply explicit operation and byte limits. Its immutable plan retains
the ordered requests and their exact semantic fingerprint input, and puts
local reference components in prerequisite-first order. It does not persist
children, allocate IDs, preflight the response, or execute any operation.
Before persisting children, call `PreflightBulkResponse` with that plan, the
trusted service root and an explicit response policy. Retain the proved byte
bound with the admitted parent. The response plan serializes terminal child
results in original request order, omits unprocessed children, and produces
no body for unresolved checkpoints. It does not validate database state or
implement the durable cutoff.
An executor can use `BulkPlan.ResolveOperation` on the original child index
with server IDs retained at admission. It substitutes only schema-declared
references and preserves the original request for replay. It does not look up
resources, establish their existence or grant execution authority.
Ordinary discovery continues to report Bulk as unsupported. A composition
with a native Bulk executor can use `BulkRequest` for borrowed request custody
and the authorized `ReadServiceProviderConfigWithBulk` read with that exact
executor's effective connection policy. Use
`ReadServiceProviderConfigForBulkOnly` when that credential has only Bulk and
discovery, so the document does not promise collection filtering or sorting.
Bulk child PATCH/ETags and the effective page and Bulk limits are preserved.
These APIs do not enable HTTP routes.
The combined service dispatches Group operations only to GroupStore/GroupMapper
and User operations only to Store/Mapper. Combined root search requires the
explicit single mixed-resource snapshot owner and otherwise fails closed rather
than returning a User-only subset. No HTTP server,
background goroutine, environment lookup, database, network client or global
registration is started by this package.

Root SCIM consumes identity and organization types; it does not depend on all
SSO implementations. Native `scim/organization` mapping and `scim/postgres`
persistence remain separate units. The latter additionally depends on the former;
this protocol profile does not unlock or verify that adapter. The full platform
scope remains 67 units; these protocol profiles alone close neither M28 nor M29.

[Security boundaries](docs/security.md), the [repository goal](docs/goal.md), and
[private vulnerability reporting](SECURITY.md) describe the remaining integration
and qualification boundaries. Parent-owned inventory and release state are not
changed by this implementation.

## Verification

Use the Go version in `.go-version`; the module's minimum remains Go 1.27.0
and this profile is not a verified release. An ordinary standalone checkout is
sufficient, without sibling repositories:

```sh
scripts/check.sh
```

`scripts/check.sh` runs the same checks as CI for the root, `organization` and
`postgres` modules: `go vet`, race-enabled tests with the `integration` build
tag, the glippy lint configured in `.glippy.toml`, govulncheck and gosec. Tool
versions are pinned in `tools/go.mod`. Run one step with
`scripts/check.sh test` (or `vet`, `lint`, `vuln`, `gosec`). The `postgres`
integration tests need `TEST_DATABASE_URL` selecting a disposable loopback
PostgreSQL control database; CI provides one. CI also runs a short fuzz smoke
for the Users correction and PostgreSQL credential/metadata fuzz targets and
scans new commits with gitleaks. Passing these checks is not runtime security
or release qualification.

glippy accepts the existing findings recorded in each module's
`.glippy-baseline.json`; new findings fail. Fix a finding, or suppress it
inline with `//glippy:ignore <rule> <reason>`. Reviewed gitleaks false
positives go in `.gitleaksignore` as exact finding fingerprints.

## License

MIT. See [LICENSE](LICENSE).

## Documentation navigation

[Complete documentation map](docs/README.md#complete-documentation-map)
