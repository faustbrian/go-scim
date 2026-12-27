# Changelog

## Unreleased

- Add the SCIM fence for SSO's organization deletion acknowledgement:
  `OrganizationDeletionConnectionCascade.SSOAcknowledgementFields`,
  `ObserveSSOAcknowledgement`, `RequirePendingDeletionForSSOAcknowledgement`
  and `RequireOrganizationDeletionForSSOAcknowledgement`. The SSO owner's
  service-actor acknowledgement command is admitted only for the cascade's
  own actor, on the exact connection at its unchanged version with the exact
  deletion and organization deletion fields; the fence locks the pending
  connection deletion and reports whether a managed binding exists. The
  organization fence is a separate call so SSO can take it after its
  provider locks.

- The organization deletion service actor also deletes a deleted
  organization's bootstrap SCIM connections, which have no managed binding
  and so no administrator could delete. Their cascade runs the same steps;
  the mapping disposition records that there were no mappings to dispose.
  `OrganizationDeletionConnectionCascade.AdmitConnection` now takes the
  exact connection scope and expected version, since a connection ID is
  unique only within its organization and provider.

- Add `OrganizationDeletionConnectionCascade.AdmitConnection`: the
  organization deletion service actor admits a deleted organization's SCIM
  connection deletion itself, under its authorization and the owner's
  pending deletion fence, disabling the connection and recording its
  deletion request as the service admission with no user. The cascade's
  acknowledgements accept that deletion request beside the
  administrator's, and only with no user.

- Add `ManagedConnectionService.WithOrganizationDeletionActor` and
  `OrganizationDeletionConnectionCascade`: the deployment's organization
  deletion service actor finishes a deleted organization's SCIM connection
  deletion through the same cascade steps an administrator runs, once
  archiving has ended every administrator's authority. Each step requires
  the actor's authorization for `OrganizationDeletionConnectionDeleteAction`
  and the organization owner's pending deletion fence, runs as its
  organization deletion record operation against the connection with no
  user, and a step that erases or retires connection data runs only while
  the organization's legal hold is unheld (`ErrOrganizationDeletionHeld`
  otherwise). Grant the service actor in every material disposition and
  hold decision policy as well: those policies decide for it as subject.
  The cascade's command lookups accept those operations beside the
  administrator's.

- Add observe-only `scim` and `scim/organization` organization deletion
  consumers. They name the archived organization's connections that are
  not yet deleted and acknowledge once the connection deletions settle;
  they never start or advance a connection deletion.

- Add the closed eight-operation `ConnectionService` contract with typed
  connection lifecycle requests/results and reveal-once credential custody.

- Add the explicit fixed `BulkUserEmploymentV1` core for title/userType alongside
  addresses. Retain the original and address-only parser/execution profiles.

- Keep schema descriptors immutable during concurrent User profile comparison.

- Add ordinary User title/userType discovery, CRUD, PATCH and bounded queries
  as descriptive projection data. Retain every existing Bulk core profile.

- Add a fixed opt-in address-aware Bulk User core for planning, reference
  resolution and child execution. Keep default/legacy profiles unchanged and
  use the same authority, validation, Store and atomic mutation pipeline.

- Support core User addresses in discovery, CRUD, atomic value-path PATCH,
  bounded filter/sort/page and projection. Retain primary and version semantics,
  enforce assigned core country alpha-2 format and preserve extension policies.
- Preserve the original Bulk User core planner and add `ExecuteBulkChild` for
  its unchanged execution schema/authority pipeline. Ordinary-only addresses
  must not reinterpret retained Bulk path errors, bounds or child results.

- Add `ParseBulkWithSchemas` for resource-specific User and Group extension
  planning and reference resolution. Preserve `ParseBulk`'s legacy shared
  descriptor selection and reject cross-resource or conflicting descriptors.

- Support core User phoneNumbers discovery, CRUD, value-path PATCH, bounded
  filtering/sorting/pagination and projection without creating verified phone
  identifiers or login authority.

- Run CI with this repository's own `scripts/check.sh` and standard tools
  pinned in `tools/go.mod`: `go vet`, race-enabled tests with the
  `integration` tag against a PostgreSQL service container, glippy,
  govulncheck, gosec and gitleaks. The repository no longer depends on
  go-library-tools; `.golib.yaml`, `modules.json`, `packages.json`, the
  Makefile and the cspell setup are removed.

- Add an exact absent-edge selector for directory role withdrawals that require
  an explicitly active User in both native Apply and final Work. Preserve
  ordinary inactive and tombstoned User removal when the selector is omitted.

- Define the detached connection reconciliation request and result. Keep dry
  run and apply distinct, bind results to the selected connection version, and
  distinguish pagination from original-operation recovery.

- Add an immutable opt-in Group-only Bulk capability profile for admitted
  ServiceProviderConfig, using the mounted executor's validated limits.
  Preserve selected resource capabilities and default no-Bulk discovery;
  this does not enable routes or User/mixed-resource Bulk.
- Reject a Group-only Bulk discovery profile that exceeds the native request
  body limit, before admission or capability disclosure.

- Represent a retired connection whose provisioning mappings were removed as
  a distinct administrative projection. Ordinary connection records still
  require nonempty mappings.

- Add the exact-version managed connection deletion request and redacted
  cascade result contracts. Local denial and pending, unknown, limited, and
  completed cleanup are distinct; this does not enable a deletion executor.

- Describe the explicit Bulk-only profile without advertising filter or sort
  support. Preserve supported Bulk child PATCH/ETags and effective limits.

- Add opt-in admitted ServiceProviderConfig independent of Bulk. Report
  resource capabilities from the selected operations and effective page
  limit without consulting resource storage or changing legacy discovery.

- Add explicit combined catalog admission for Schemas list/get and ResourceTypes
  list/get after current authority and bounded profile validation. Reuse the
  original catalog/bounds and one guarded synchronous gate before lookup,
  including valid unknown IDs, without changing ordinary discovery,
  ServiceProviderConfig, Bulk or sibling operations.

- Add explicit combined root Search admission after current authority and typed
  mixed query planning, before one scoped RootSnapshotter read. Preserve global
  filter/sort/page/projection semantics, original deadlines, redacted denials and
  descendant reentry/disclosure fences; ordinary and typed selections are unchanged.

- Add explicit GroupSearch-only admission after bounded SearchRequest and Group
  query validation/current authority, before the scoped Group snapshot. Preserve
  projection, original deadlines, redacted denials and descendant reentry/final
  disclosure fences without changing ordinary search or admitted Get/List.

- Add opt-in UserSearch-only admission after the existing bounded SearchRequest
  parsing and current bearer/operation authority, before its scoped snapshot.
  Preserve filter/sort/page/projection semantics, redacted quota denials and
  original deadline/disclosure fences; ordinary and Get/List paths are unchanged.

- Add the redacted original `ConnectionUpdateResult` contract for managed
  mapping changes without bearer material or renewed authority.

- Add canonical nonsecret managed `TokenID` validation and the closed
  `TokenRevocation` propagation result contract.

- Add explicit conditional GroupDelete admission after current bearer/operation
  authority and bounded target, strong If-Match, empty-body and query preflight,
  before command or Store effects. Preserve original canonical headerless and
  optional-key recovery, empty 204 replay, atomic conditional deletion, member
  isolation, unknown outcomes and original authority/disclosure fences;
  ordinary execution and sibling selections are unchanged.

- Add explicit conditional GroupPatch admission after current bearer/operation
  authority and existing bounded target, strong If-Match and Group PatchOp/schema
  preflight, before command, mapping or Store effects. Preserve the complete
  ordered patch, canonical Store command/replay, no-op metadata, exact-connection
  typed membership, atomic conditional writes and original authority/disclosure
  fences; ordinary execution and sibling selections are unchanged.

- Add explicit conditional GroupReplace admission after current bearer/operation
  authority and bounded target, strong If-Match, replacement/schema/member
  preflight, before command, mapping or Store effects. Preserve complete
  replacement semantics, canonical Store command/replay, exact-connection typed
  membership, atomic conditional writes, original deadlines and redacted
  disclosure/reentry fences; ordinary execution and sibling selections are
  unchanged.

- Add explicit GroupCreate admission after current bearer/operation authority
  and bounded Group/member preflight, before command, mapping or Store effects.
  Preserve canonical Store command/replay, exact-connection typed membership,
  atomic write authority, original deadlines and redacted disclosure/reentry
  fences; ordinary execution and sibling selections are unchanged.

- Add explicit GroupGet/GroupList admission after current bearer and operation
  authority, before GroupStore reads or projection. Reuse original deadlines,
  redacted denials, descendant-context reentry and final disclosure fencing;
  preserve Group query/version semantics, ordinary execution and User selections.

- Add explicit conditional UserReplace admission after current authority and
  existing bounded replacement/strong If-Match preflight, before command,
  mapping or resource effects. Preserve omitted-field replacement semantics,
  canonical Store command/replay, CAS and original authority/disclosure fences;
  ordinary execution and other operation selections are unchanged.

- Add explicit conditional UserPatch admission after current authority and
  existing bounded request, PatchOp and strong If-Match preflight, before
  command, mapping or resource effects. Preserve the complete patch, canonical
  Store command/replay, atomic CAS and original authority/disclosure fences;
  ordinary execution and other operation selections are unchanged.

- Add explicit conditional UserDelete admission after current authority and
  existing target/If-Match preflight, before command or receipt effects.
  Preserve Store-owned deletion, headerless replay and unknown outcomes;
  ordinary execution and other operation selections are unchanged.

- Add explicit UserCreate admission after existing request validation and current
  bearer/operation authority, before mapping or command effects. Retain canonical
  Store writes and replay, original deadlines and disclosure fencing; fail closed
  on denial, cancellation, expiry, panic and reentrant gate execution without
  changing ordinary Execute, admitted reads or sibling services.

- Add an explicit UserGet/UserList selection requiring a synchronous trusted
  gate after current bearer authentication and authorization, before resource
  I/O. Preserve original authority deadlines and final disclosure fencing;
  normalize redacted admission denials and bounded 429 retry metadata without
  changing ordinary execution, sibling services or enabling HTTP routes.

- Add immutable, credential-free managed connection records, canonical IDs,
  and bounded mapping paths and sets. The released authenticator `Connection`
  and available connection-management operations are unchanged.

- Add redacted, persistence-neutral Bulk request custody and authorized
  discovery rendering for an explicitly selected executor's effective limits.
  Support an after-authentication protocol rate decision and bounded 429
  retry metadata without changing the SCIM Error body shape.

- Suppress resource locations on Bulk errors for unsupported methods,
  without changing the planned dependencies or response-size bound.

- Expose the normalized, optional `scimType` from a protocol error without
  changing its JSON or exposing private diagnostics.

- Resolve request-local Bulk targets and schema-declared references using IDs
  from the native admission, including forward and cyclic references. Ordinary
  strings and the original request fingerprint input are unchanged.

- Preflight the worst-case Bulk response before native admission and serialize
  terminal child results in request order without exposing skipped children.
  Bulk execution and discovery remain disabled.

- Parse bounded Bulk requests into an immutable ordered child list and a
  deterministic dependency plan. This does not enable or advertise Bulk.

- Document the optional native Groups selection and its typed directory
  references, without changing root protocol APIs or default Users selection.

- Document the optional PostgreSQL adapter's configured discovery and complete
  Users CRUD/PATCH/query profile, with organization and global deprovisioning
  kept outside that selection. Root protocol APIs remain unchanged.

- Allow trusted durable preparation to retain replace/PATCH version and
  modification time while preserving resource identity, creation time and
  no-op PATCH metadata. Nil selection preserves existing generation.

### Fixed

- Run hosted verification on Go 1.27.4, matching the tested native adapter
  toolchain while preserving the public modules' Go 1.27.0 minimum.

- Accept the durable Store's original server command on fresh admission instead
  of requiring the protocol's unused proposal. Scope, operation, target,
  precondition, canonical request and lookup key remain exact; fresh connection
  observations cannot be substituted or renewed. This permits composition with
  the existing kernel idempotency allocator without another command journal.
- Accept optional retained server-only creation metadata from durable admission
  so keyed concurrent/recovery attempts preserve one original resource identity,
  version and timestamps. Validate it before mapping and keep the exact committed
  resource check; existing Stores without this selection retain their behavior.

- Apply primary validation, defaults, sorting and PATCH reassignment consistently
  to configured descriptor spellings, retaining canonical keys and omitted/false
  siblings without creating aliases or persisted comparison defaults.
- Compare omitted and explicit-false `primary` consistently in multi-valued
  element sets: reject supplied equivalents and retain original representation,
  version and modification time for existing-member PATCH additions and replay.
- Preserve valid username substring and empty-fragment predicates without
  weakening full RFC 8265 username admission or scoped uniqueness.
- Apply the full pinned RFC 8265 UsernameCaseMapped/Unicode 17 comparison policy
  to core usernames without rewriting source names or IDs. Expose a shared
  versioned uniqueness-key contract for Stores; existing indexes require
  explicit collision reconciliation and migration to adopt this policy.
- Compare empty strings lexically in relational filters while preserving
  sorting's unassigned placement and stable resource-ID tie-break.
- Treat omitted multi-valued `primary` as false in queries and PATCH selectors
  without fabricating missing collections or persisting client-unsupplied data.
- Validate PATCH operands before semantic equality or set-key construction,
  including bounded exact decimals outside the finite float64 range. Preserve
  partial immutable complex updates and Store-owned read-only descendants.
- Return supplied request-only attributes on write and replay responses, and
  retain minimum ancestors of always-returned descendants in projections.
- Reject binary ordering filters and missing logical-operator gaps; bound
  projection path counts before allocating split slots.
- Preserve complex PATCH siblings and immutable descendants; freeze selection
  before primary reassignment and reject ambiguous pathless aliases.
- Enforce snapshot/PATCH/output budgets before materialization and redact late
  state-dependent errors without changing actual commit outcomes.
- Canonicalize stored projection names, enforce binary/reference representations,
  compare schema-equivalent set/immutable values, and retain no-op timestamps.

### Added

- Add an optional PostgreSQL module for configured active SCIM User creation
  and scoped reads using the existing identity coordinator and current primary
  authority owners. Native user/projection, result, audit and outbox effects
  share one transaction. Other protocol and connection-management operations
  remain unselected; install the documented owner histories before activation.

- Opt-in combined root search through one explicit scoped User/Group snapshot
  owner, with schema-aware filtering, sorting, projection and exact bounded
  pagination. Existing combined configurations without that owner continue to
  return 501; existing single-resource APIs are unchanged. This extends the
  earlier combined composition without inferring a cross-type store snapshot.

- An additive combined User/Group protocol service with one shared authority
  and effective-limit configuration, truthful bounded discovery for both typed
  owners, immutable per-resource extensions and conflicting-schema rejection.
  Existing single-resource APIs are unchanged. Combined root search, Bulk and
  native provisioning remain unsupported by this selected composition.
- An additive storage-neutral Groups protocol profile with distinct GroupStore
  and GroupMapper contracts, matching discovery, Group CRUD/atomic PATCH and
  bounded filter/sort/page/search. Existing Users APIs remain User-specific.
- Bounded immutable typed Group members with local canonical references,
  duplicate-identity denial, explicit atomic same-connection existence fencing,
  and the existing strong-version, original-authority and replay/outcome rules.
  Native organization reconciliation and provisioning remain separate work.
- A storage-neutral SCIM 2.0 Users protocol-service profile with authenticated,
  authorized organization/provider scope, accurate discovery, create/read/replace,
  atomic PATCH intent, bounded deterministic list/search and delete/absence.
- Strong opaque ETags, mandatory mutation preconditions, typed redacted errors,
  schema/returned/mutability enforcement and explicit atomic store/replay contracts.
- Required original-read authority metadata with an exclusive twenty-second
  maximum, earliest contributing/token expiry and remaining-budget contexts;
  cached observations and retries cannot renew freshness. Expired responses are
  withheld without claiming rollback of a previously valid commit.
- Explicit rejection of disabled Groups, Bulk and password writes. Durable
  provisioning, connection lifecycle and native adapters remain separate work.
