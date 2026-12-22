# Native SCIM configured Users and Groups

`github.com/faustbrian/go-scim/postgres` composes the public SCIM protocol with
the existing PostgreSQL identity, organization, authorization, audit and
transactional-outbox owners. It does not implement another identity engine,
transaction coordinator or command journal.

For one explicitly mapped direct Group/User-to-team observation, select
`NewManagedConnectionCookieGroupMembershipReconciler` with exactly one Group
and member in the existing `DirectoryMappingConfig`. Its cookie dry-run uses
the original Work and exact organization source attribution; mapping changes
cannot reuse an original key or continuation cursor. In-sync is uncounted,
missing source grants report Update, changed source absence reports Remove,
and stale/unmapped state remains Conflict. These are proposed contribution
changes, not repairs: that constructor keeps Apply closed, local grants and roles are untouched,
and the ordinary constructor keeps its original behavior. Install the existing
team, team-lifecycle and directory-team-grant schemas before selecting it.

## Selected profile

The public service composes authorized discovery and Users create, get, replace,
PATCH, delete, list and POST search with the root protocol's schema, filtering,
sorting, attribute projection and pagination semantics.
Explicit `Config.Extensions` selects additional User projection schemas with
the same runtime and discovery contract; see the [native extension walkthrough](docs/user-extensions.md).
Configured tenant and connection IDs contain 1..64 ASCII letters, digits,
underscores or hyphens because the required native audit owner uses the exact
tenant in its context and the exact connection ID as its subject. Organization
and provider IDs retain their 128-byte bounds. The schema's 128-byte columns do
not widen this selected public profile.
`userName` is required; `displayName` is optional. Configured scalar mappings go
through the actual identity `AttributeProcessor` into the declared native schema.
An unconfigured display name remains SCIM projection data. Removing a configured
display name clears its native scalar to an explicit empty string; the configured
field policy must permit that empty value for removal. Other core
attributes, including names, emails and `active:false`, remain schema-validated
SCIM projection data. They do not create verified identifiers, suspend or restore
a global user, or change organization membership. SCIM `externalId` remains byte-exact, nonunique
connection correlation; it never selects or links an existing identity.

The original `Service` remains Users-only and returns 501 for Groups and Bulk.
The separately selected `GroupsService` exposes only Groups and their discovery;
it returns 501 for Users, combined root search, Bulk and connection lifecycle.
Organization membership mapping, SSO synchronization, HTTP routing and native
connection lifecycle remain separate work. DELETE removes only this connection's
SCIM projection; it does not delete the global kernel user. Credential/password
writes retain the root protocol's explicit unsupported decision. This selected
Users milestone is not organization provisioning or whole-unit qualification.

## Managed connection provisioning

An explicitly selected standalone managed User Replace can set `active:false`
and retire the exact current directory membership source in the same transaction
as the projection and mapped attributes. Other directory sources and independent
local memberships remain in effect. A fresh explicit inactive Replace also
settles any current directory source on an already-inactive projection.
Omitting `active` or explicitly restoring
`active:true` does not infer a directory grant or withdraw one. A retry of the
original completed Replace retains its original result; this is not Bulk PUT.

Apply `ManagedConnectionsMigrationSource` alongside the native SCIM migrations.
Select `NewManagedConnectionService` with the native session and provisioning
composition. The administrator that creates a managed connection can receive
its bearer once; retry, Get and List return only the safe record. Keep the
bearer with the exact directory provider and use it with
`ExecuteManagedProvisioning` for User Create, Get, List and conditional Delete.

For read-only drift inspection, install the existing Groups and organization
directory-membership histories and then `ManagedConnectionReconcileResultMigrationSource`
after the identity command and managed connection histories. Select
`NewManagedConnectionCookieReconciler` with the native managed connection
service and retained synchronizer keys. Pass the original browser session,
stored synchronizer, exact request key, expected connection version and
bounded dry-run page selector. An exact authorized retry returns its original
result instead of rescanning resources. Use a distinct request key for the
next page. Dry-run results never authorize or apply repairs.

For the separately selected User membership-withdrawal Apply profile, use
`NewManagedConnectionCookieMembershipWithdrawalReconciler` with Apply and
`Limit: 1`. After installing the existing withdrawal effect history, each
page can retire only its selected inactive/deleted User's exact current source
contribution. A committed page may return a User continuation; use a new key
for that next page, but repeat the same key and selector after an unknown
outcome to recover the original parent and child. This is a live keyset walk,
not an immutable inventory snapshot, and it does not skip unsupported Users.
Local and other-source grants remain untouched. That User constructor leaves Group Apply closed;
the ordinary constructor remains dry-run only and no HTTP route is added.

For one preadmitted Group source withdrawal, select
`NewManagedConnectionCookieGroupMembershipWithdrawalReconciler` with the exact
one-Group/User mapping and `ManagedConnectionGroupWithdrawalConfig`. Supply
the existing SSO generation-bound `DirectorySyncContributor`, original generation
ID and complete one-child removal batch. Apply accepts only `Limit: 1` and the
initial empty cursor. Native parent Work freezes and rechecks the genuine empty
or tombstoned Group and active mapped User; the existing SSO registered child
independently owns grant authority and checkpoint settlement. Only its committed
receipt permits `Remove: 1`. After an unknown outcome, repeat the same key and
selector, with the same original batch/generation and contributor binding.
No local/different-source grant, role, identity or SCIM projection is changed.
That withdrawal constructor selects no Group adds/updates, scans, continuation
or HTTP mounting.

For one preadmitted Group source add/repair, select
`NewManagedConnectionCookieGroupMembershipRepairReconciler` with the same exact
mapping discipline and `ManagedConnectionGroupRepairConfig`. Supply the actual
generation-bound SSO contributor and original one-child Add batch. Only Apply,
`Limit: 1` and the initial empty cursor are accepted. The distinct protected
Group-add schema freezes the genuine present edge and active mapped User;
organization Work rejects a source already in sync. The separately admitted
SSO child adds or repairs only its own missing, inactive or stale contribution.
Only its actual committed receipt/checkpoint permits `Update: 1`; a prepared
parent is not successful application. Retry an unknown outcome with the same
key, selector, mapping, generation and batch. Local/different-source grants and
User/withdrawal profiles stay unchanged. No general Group CRUD, scan,
new migration or HTTP mounting is selected by this constructor.

A next Group page is a new selection in the same generation: its own one-Group
mapping, an Add batch whose predecessor is the previous page's committed
checkpoint, and a new key. An earlier page's retry after a later page advanced
the generation returns its exact original result only when its contributor
comes from SSO `ForGenerationWithRetainedGroupReplay`; the ordinary
`ForGeneration` contributor refuses it and no success is disclosed. While the
generation has a pending batch, that retry is refused too; it is retryable with
the same key and selector once the pending batch settles, not a failed page.

`ManagedConnectionDeletionMigrationSource` prepares optional deletion storage;
it does not activate an administrator operation. Apply its unused, increasing
versions after `ManagedConnectionsMigrationSource`: create empty admission
storage, expand the state check without scanning rows, then validate it in a
separate transaction. The migration uses a bounded lock wait and no backfill.
Keep the history on code rollback so previously admitted denial and cascade
records are not lost. Append `ManagedConnectionDeletionHoldMigrationSource`
so the stored hold observation can be unassessed rather than invented.
Do not enable a deletion writer before this history and the updated
compatibility set are installed.

After installing the history, `ConnectionDelete` accepts a fresh native
administrator session, `org:scim-write`, and a `scim.ConnectionDeleteRequest`
with the exact connection ID and expected version. A successful call denies
only that connection's bearer and provisioning authority, advances its version,
and returns the generation-one pending cascade. Same-input retries recover the
original result through the existing command journal; no caller key, replacement
cascade, or successful result for an unresolved commit is accepted. Pending
admission does not delete users, memberships or mappings. An unassessed legal
hold never permits erasure. Terminal cleanup and HTTP composition are separate
features.

For a browser transport, opt into `NewManagedConnectionCookieDeleter(service,
retainedCSRFKeys)` and call `ConnectionDeleteCookie` with the original native
session cookie and its `X-CSRF-Token` value. The HTTP owner must check HTTPS,
the trusted tenant host and exact Origin before invoking it.
`ConnectionDeleteCookieRateActor` checks only current session and synchronizer
authority for quota attribution; it does not authorize deletion. An exact
retry requires the same current original session and cannot switch to bearer.

For an operator-owned cleanup worker using the Bulk profile, apply
`ConnectionDeletionBulkInventoryMigrationSource` after the Bulk graph and
connection-deletion histories. Build its index on a dedicated connection
with a short connection-level lock timeout. Verify the index is valid
before enabling `ObserveConnectionDeletionBulk`. If the build is interrupted,
inspect the exact index and explicitly drop an invalid build concurrently
before retrying; do not drop the native deletion or Bulk histories on code
rollback.

The observer requires an already authenticated, trusted cleanup caller and
the exact admitted connection, cascade ID/generation, aggregate version and
trigger event. It pages retained Bulk parent IDs without using the revoked
provisioning bearer or returning payloads. A parent is incomplete when any
child is not terminal. An empty page covers only the requested suffix in that
observation; it is not a cleanup acknowledgement or proof that any data can
be erased. Missing Bulk storage or its index returns unavailable, not empty.

For durable resumption, also install `ConnectionDeletionBulkProgressMigrationSource`
at a new version after the inventory source. Call
`RunConnectionDeletionBulkProgress` with an unexpired, fresh native
administrator session bearer, `org:scim-write` and the exact pending
admission. Supply the expected revision and an attempt key, not a cursor.
Each command advances at most 32 parents and stops before the first incomplete
parent. The checkpoint and its original command receipt commit together.
Repeat an uncertain attempt with the same attempt key and original session;
it returns the original checkpoint even after later revisions. After a
known noncommit, use a new attempt key; the revision can be unchanged.
This bounded native worker installs no scheduler or route and does not
settle unfinished children, acknowledge cleanup, close the cascade, or
authorize erasure. Keep its immutable history on application rollback.

Install `ConnectionDeletionBulkChildSettlementMigrationSource` separately,
after the Bulk result history, before enabling
`SettleConnectionDeletionUnstartedBulkChild`. Validate its new constraint
with `ConnectionDeletionBulkChildSettlementValidationMigrationSource` in
a later migration. An authorized administrator can then settle one exact
ready acyclic child whose original command has no permanent claim. It becomes
failed with status 503 and can no longer block a checkpoint for that parent.
Current or retired original claims remain unresolved here. Keep the optional
column on code rollback. The operation does not run original provisioning
work, settle other children, acknowledge cleanup or close the cascade.

For a previously claimed child, use
`SettleConnectionDeletionAbortedBulkChild` only after its original
journal proves a definitive dependency-failure rollback. The native
operation matches the locked child and its create allocation or retained
mutation binding. It preserves the original journal, receipt and audit and
writes its own keyed settlement using the same marker migration. Typed denials,
retired claims and pending or uncertain outcomes are not converted to 503.

For an expired pending original Group create, use
`RecoverAndSettleConnectionDeletionBulkGroupCreate` with the exact deletion,
ready acyclic child and current administrator. It stages the original failure
receipt and marks the child failed with 503 in the same transaction, using the
existing marker migration. A live lease, positive or unavailable evidence, or
an original lock held by another writer does not release the blocker. Retry an
uncertain cleanup result with the same key; after a definitive failed attempt,
use a new key. This does not run the original provisioning command.

To apply the pending deletion's audit consumer, install
`ConnectionDeletionAuditAcknowledgementMigrationSource` after deletion
admission and select `WithConnectionDeletionAuditAcknowledgements` with a
dedicated current signing key and its retained versions. An authorized
administrator calls `AcknowledgeConnectionDeletionAudit` for the original
scope and trigger. It verifies the retained original audit and commits one
signed checkpoint. An exact retry from the original current session uses
the same key and does not re-sign. Missing or conflicting audit evidence
cannot acknowledge. This leaves the connection denied and the cascade
pending; it is not a terminal deletion or erasure operation.

For a managed deletion's hold decisions, apply
`ConnectionDeletionHoldDecisionMigrationSource` after the nullable admission
hold migration, then select
`WithConnectionDeletionHoldDecisions` with a dedicated privacy policy. The
policy must bind `privacy-administrator` to the exact tenant, connection,
cascade, expected hold revision and requested state. The host must advance
the same kernel actor-authorization version if that permission changes.
Ordinary SCIM administrative authority remains necessary and is not
sufficient. The existing managed command policy must also select the hold
operation; no HTTP route is mounted by this option.

Invoke `RecordConnectionDeletionHold` with revision zero for the first
decision, or the latest revision for a subsequent change. Use only opaque
references and safe reason codes; do not pass case notes. The native command
records each explicit held or clear decision with audit and outbox effects.
It preserves the original admission state; absence never means clear, and
no decision alone authorizes erasure or completes the cascade. An exact
same-key retry returns its original revision after current authentication
and authorization. Keep the migration and history on application rollback.

To remove a pending connection's revoked bearer verifier, first install
`ConnectionDeletionVerifierDispositionMigrationSource` after the hold, Audit,
SSO, and organization checkpoint histories. Apply both forward migration
versions before enabling the operation. The expansion changes only metadata
and adds an empty checkpoint table; the second migration validates the rule
that active and ordinarily revoked connections still require a verifier.
Leave both changes in place when rolling back application code.

Select `WithConnectionDeletionVerifierDisposition` with a dedicated retention
policy for `ConnectionDeletionVerifierDispositionPermission`. Bind the policy
to the exact tenant, connection, original cascade and trigger, clear hold
revision, and material `credential-verifier`. Update the same kernel actor
authorization version when that permission changes, and select the native
command in the existing managed admission policy. Neither ordinary SCIM
administration nor a hold release grants this permission automatically.

Call `DisposeConnectionDeletionVerifier` with the original scope, current
clear revision and an idempotency key. It checks the accepted SSO retirement,
organization preservation at an exhausted Bulk revision, and audit checkpoint
before atomically removing the verifier and recording one audited disposition.
Retry an uncertain result with the same still-authorized session, request and
key; a historical retry can succeed after a later hold without changing data.
This keeps the connection disabled and preserves mappings, directory
resources, local accounts and original recovery evidence. It does not purge
older storage copies, acknowledge the SCIM consumer, or complete deletion.

Retired provisioning mappings have a separate retention operation. Upgrade
every native and HTTP management reader sharing these tables before enabling
mapping disposal; old readers reject a row with no mappings, including pages
containing that row. Install `ConnectionDeletionMappingDispositionMigrationSource`
after the hold and Audit/organization receipt histories. The migration uses
bounded metadata locks, creates empty checkpoint storage, and removes no
data. Keep compatible readers and the migration installed after first use.

Select `WithConnectionDeletionMappingDisposition` and allow
`ConnectionDeletionMappingDispositionPermission` only for the exact material
`provisioning-mappings` and the original deletion and hold scope. Keep its
effective authorization version synchronized with the kernel as for verifier
disposition. An authorized caller uses `DisposeConnectionDeletionMappings`
with the current clear hold and the same required native prerequisites; this
does not require prior verifier removal. Get and List then return the same
pending scope, policy and version with `MappingsDisposed()` true and no
mapping entries. Current auth still gates reads and historical keyed replay.
The storage guard rejects unowned removal and cannot restore disposed rows.
No directory projections, local memberships, or other mapping sources change.

Retired current external IDs have their own retention command. Install
`ConnectionDeletionExternalIDDispositionMigrationSource` after the SCIM User
and Group schemas and the hold, Audit, and organization checkpoint histories.
The migration creates empty progress storage and removes no data. Select
`WithConnectionDeletionExternalIDDisposition` and grant
`ConnectionDeletionExternalIDDispositionPermission` only for the exact
deletion scope, clear hold revision, and `current-external-ids` material.
`DisposeConnectionDeletionExternalIDs` starts at expected revision zero.
Continue with a new request key and the returned revision until `Exhausted`;
reuse the original key and input to recover an ambiguous result. Each command
visits at most 16 rows, in User-then-Group order, under the current hold and
required native cleanup checkpoints. It clears only the current external-ID
values and preserves local users, memberships, and unrelated resource fields.
It neither removes historical request payloads and backups nor finalizes the
deletion cascade.

Terminal Bulk mutation preparations have a separate retention command. Install
`ConnectionDeletionBulkPreparationDispositionMigrationSource` after the Bulk
mutation-preparation, hold, organization, and audit histories. The migration
checks the existing preparation column without reading any rows, then creates
empty progress storage. Install it before selecting
`WithConnectionDeletionBulkPreparationDisposition` and granting
`ConnectionDeletionBulkPreparationDispositionPermission` for the exact
pending scope, clear hold and `bulk-mutation-preparations` material.
`DisposeConnectionDeletionBulkPreparations` visits one terminal parent (up to
1,000 children) per command. Start at revision zero and use the returned
revision with a new key until `Exhausted`. Retry an ambiguous result with the
same key, scope, clear hold revision and still-authorized session. The command
clears only the stored encrypted child pre-images and preserves the graph,
terminal results, commands, audit, outbox and local directory records. Keep the
migration and progress on application rollback. It does not remove standalone
preparations, historical storage copies or the deletion cascade.

For a known standalone managed User PATCH, install both steps from the
kernel's `SCIMStandalonePreparationDispositionMigrationSource` after the
request-key preparation history. Select
`WithConnectionDeletionStandalonePreparationDisposition` and grant
`ConnectionDeletionStandalonePreparationDispositionPermission` for the exact
pending scope, clear hold revision and `standalone-patch-preparation` material.
Supply the original PATCH command ID to
`DisposeConnectionDeletionStandalonePreparation`. The operator requires native
Audit, SSO, organization and exhausted Bulk checkpoints for the same deletion.
Retry an uncertain outcome with the original parameters, key and currently
authorized administrator. The receipt identifies only the disposition and
original command; it never contains the original preparation or result.

Selection requires the retained original namespace seed, principal, compatible
connection profile and encryption key. Missing, malformed, unsupported and
nonterminal originals are not erased. Keep both migration steps on rollback;
existing active provisioning remains unchanged, and reverting the application
cannot restore erased ciphertext. This operator does not enumerate requests,
erase other verbs or backups, or complete the deletion cascade.

For the organization bridge, install
`ConnectionDeletionOrganizationAcknowledgementMigrationSource` after the SSO
acknowledgement and Bulk progress migrations. Select SSO verification with
`WithConnectionDeletionSSOAcknowledgements`, then configure a separate
current signer and retained keys using
`WithConnectionDeletionOrganizationAcknowledgements`. Enable the operation
only after these migrations are applied. Rolling back the caller does not
remove the immutable checkpoint or either prerequisite.

A fresh authorized administrator calls
`AcknowledgeConnectionDeletionOrganization` with the exact original scope
after the SSO proof is accepted and the scoped Bulk scan is exhausted. The
bridge retains local identities, memberships, teams, roles, and attribution:
withdrawing any of them requires a separately admitted owner command. The
signed checkpoint is not SCIM payload disposal or cascade finalization.
Retry an uncertain outcome using the original session, scope and key. After
a confirmed noncommit and resolution of its prerequisite, use a new key.

Use `ExecuteManagedAdmittedDiscovery` for the combined Schema and ResourceType
list/get catalog. Give it the same trusted Group member limit as the directory
configuration. Both User and Group policies authorize the exact operation and
the result retains the original connection and deadline. Structurally valid
unknown targets consume one admission and return not found only while the
connection is still authorized. Catalog reads neither fetch directory resource
payloads nor select ServiceProviderConfig or Bulk.

Select `ExecuteManagedAdmittedServiceProviderConfig` separately for capability
discovery. Pass a `scim.ServiceProviderCapabilities` derived from the mounted
routes and the same Group member limit. Both resource policies authorize the
exact read, one gate receives the current configured client and tenant, and
the original native authority is checked before disclosing the effective page
limit and capability flags. No resource or command is queried. The catalog
and preprovisioned Bulk discovery retain their existing selections. Use an
explicit Group Bulk capability from the core only when that route is mounted
with the same limits; this discovery call does not enable Bulk execution.

Call `ConnectionUpdate` with the exact organization, provider, connection ID,
expected version, selected mappings, `RemoveMembership` policy and required
idempotency key. A fresh native administrator session with explicit
`org:scim-write` is required. The supported profile retains `userName` and can
enable or disable optional `displayName`; mapping order is normalized before
key admission. Unsupported mappings or deprovisioning policies fail closed.

The update atomically changes the managed mapping, next connection version
and actual native provisioning profile with its protected audit and lifecycle
event. The existing bearer ID, digest and expiry remain unchanged. Subsequent
provisioning with that bearer uses the new mappings; existing identity fields,
membership contributions, SCIM resources and siblings are not rewritten.
Removing the mapping does not erase already provisioned display names.

The result contains only the original redacted successor. Matching keyed
retry, including recovery after a lost commit acknowledgement, returns that
original version even after a later update. A changed supported mapping, scope
or expected version with the same key conflicts. Unresolved outcomes stay
reserved and cannot execute as a new command. Current fresh session and exact
native authority are required for replay; changed or withdrawn original
authority denies disclosure. The original short effect-authority deadline is
never renewed by retry. No additional migration or dependency is required.

For a canonical public HTTPS cookie endpoint, explicitly compose
`NewManagedConnectionCookieUpdater(service, retainedCSRFKeys)` and call
`ConnectionUpdateCookie` with the same request and the submitted synchronizer.
The adapter snapshots 1..64 unique positive key versions and selects only the
version named by the current native cookie session. Wrong, missing or stale
synchronizers fail before original key admission or recovery; Apply and final
commit fence the exact original session inside the existing Work. The cookie
intent is distinct, so the same actor and raw key cannot cross-recover bearer
and cookie updates. `ConnectionUpdateCookieRateActor` performs the same current
cookie/freshness/synchronizer admission without target or journal IO for a
transport-owned pre-quota check; it grants no organization permission. Configure
the existing session CSRF migration before cookie issuance. Host, HTTPS, origin
and cookie policy remain HTTP responsibilities. Other managed operations and
the existing bearer request and sealed-input formats are unchanged.

For managed bearer rotation, call `PrepareConnectionRotate` with the current
administrator authentication, connection ID and expected version, then retain
its opaque `identity.Command`. Pass that exact command and the same target and
version to `ConnectionRotate` with current administrator authentication. Neither
entry point accepts a client `Idempotency-Key`. Preparation retains the original
nonsecret input in the kernel's existing canonical POST mapping; it does not
withdraw or issue a bearer. The original authority deadline is not renewed by
retrying preparation.

Only an invocation that newly commits the rotation receives its successor
bearer. Keep it at the provider's secret boundary. The predecessor credential
is revoked with zero overlap in that same transaction, alongside the connection
version, protected audit and lifecycle outbox event. The result names the exact
previous credential and its `PreviousBearerRevoked` disposition. A same-command
retry or recovery after an unknown commit returns only the original connection
metadata and disposition, never a bearer. Rotation preserves existing Users,
organization membership contributions and mappings. It does not enroll or alter
configured version-one credentials, install HTTP routes, or enable other
connection lifecycle operations. No new SCIM migration is required; the existing
kernel request-key/prepared-input histories must already be installed.

For cookie-only rotation, compose `NewManagedConnectionCookieRotator` with the
same service and retained dedicated CSRF keys. Call
`PrepareConnectionRotateCookie`, then `ConnectionRotateCookie` with its exact
server command and the submitted synchronizer. Both authenticate using the
cookie credential kind and reject wrong, missing or withdrawn stored state
before admission or recovery. Apply and final commit fence the original session
and its synchronizer in the existing Work. The canonical target/version selector
is shared with bearer rotation, but cookie intent is distinct: the first
transport's original cannot be recovered or independently allocated by the
other. Bearer selector, intent and sealed input formats remain unchanged.
`ConnectionRotateCookieRateActor` supports a transport-owned pre-quota check
without target or journal IO; it grants no organization permission. Current
`org:scim-write`, configured-owner and selected SSO-deletion fences still apply.
The existing session CSRF migration is required before cookie issuance; no new
rotation storage or migration is introduced. HTTPS, origin and cookie policy
remain HTTP responsibilities.

For individual managed bearer revocation, retain the nonsecret `TokenID()`
from the original `ConnectionCreateResult` or `ConnectionRotateResult` with its
connection ID and version. These additive methods leave the existing result
field layouts unchanged. Metadata-only recovery results return a zero token
ID: they are not current-credential lookup APIs and cannot recreate lost bearer
custody.

Call `PrepareConnectionTokenRevoke` with current administrator authentication,
the exact connection ID, expected version and token ID. Retain its opaque
`identity.Command`, then supply that same selection and command to
`ConnectionTokenRevoke`. Both calls require a currently authenticated, still
fresh native administrator session and the distinct `org:scim-credentials`
permission; `org:scim-write` is not a substitute. No caller idempotency key is
accepted. Original authority is capped at 20 seconds and never renewed by
preparation or retry. Identity, session, organization and scoped policy owners
fence that original authority inside Apply and the final commit check.

The exact current credential and connection version are compared under the
same connection lock as rotation and native provisioning. A new commit changes
only that credential's local state to revoked, advances the connection version,
and atomically records its command, protected audit and lifecycle event. It
returns `ConnectionTokenRevokeResult{Propagation: scim.Revoked}` with no bearer
field. The same original command returns that original result on recovery,
including after a lost COMMIT acknowledgement; an unresolved outcome returns
an error and no result. It cannot revoke a concurrently installed successor.
Native revocation has no external propagation stage. It does not remove the
connection, mappings, Users, Groups, organization contributions or sibling
credentials, and does not select HTTP, SSO or connection deletion. No new
migration is required.

#### Retire a managed connection during enterprise provider deletion

For the managed SSO profile, install the organization adapter's provider
source deletion migration on the same primary, then use
`WithSSOProviderDeletionFence` for managed writes and provisioning. A committed
tombstone denies that provider's bearer and new connection/rotation work before
any per-connection retirement. Unavailable tombstone storage denies use too.
The selected service retains the native organization epoch fence so a protected
write cannot continue with authority captured before deletion. Administrative
reads still follow their original policy, and unrelated providers are unaffected.

Before recording a provider-wide connection scan, install
`SSOProviderConnectionAdmissionFenceMigrationSource` after the SCIM base and
organization provider-source deletion migrations on the same primary. The
database guard covers both managed and configured inserts, including from older
binaries. It serializes new connection admission with the organization row
used for deletion and rejects only new addresses for that exact deleted source.
Existing connections are unchanged; keep the guard installed on application
rollback. This guard does not replace runtime bearer denial or settle existing
connections. The database guard runs with the connection writer's privileges;
that role must be able to read the exact organization and source rows and take
the retained organization lock.

The SSO deletion owner selects
`SSOProviderDeletionConnectionRetirementOperation` and its descriptor in the
existing native coordinator. It binds the original cascade and generation,
the exact managed connection scope, and its expected version. Use the exact
connection ID as the command RecordID for connection-scoped audit and
lifecycle versions. Existing cascade-bound commands remain accepted. After native
identity/session authorization and the current provider/cascade fence, call
`RetireSSOProviderConnection` in that command's Apply Work and
`RequireSSOProviderConnectionRetirement` at the final commit check. Propagate
every error to abort; the adapter does not own a transaction or journal.

The exact active connection becomes revoked at the next version. Its old
bearer no longer authorizes provisioning. Digested credentials, the original
command history, mappings, Users, Groups and memberships are retained. An
unknown result must be recovered from the original native command, not from
the connection's current state. This adapter retires one connection; it does
not scan the provider, close the SCIM consumer or attest remote-system cleanup.

For bounded provider-wide discovery, `ListSSOProviderConnectionInventory` on the
selected service reads at most 64 connections using the existing primary key.
Start with an empty ID, then pass the last returned ID to continue. Retired and
active rows keep their addresses; active configured rows remain visible as
unmanaged and must not count as settled. This detached discovery query adds no
index or durable progress; an empty page alone does not prove retirement.

For durable progress, install `SSOProviderConnectionSettlementMigrationSource`
in addition to the admission fence. The authorized SSO owner can observe the
next page from the stored cursor and retire active managed connections through
the exact retirement command above. In the registered settlement command's
borrowed Work, call `AdvanceSSOProviderConnectionSettlement`, then
`RequireSSOProviderConnectionSettlement` for its final fence. Progress never
crosses an active connection. A full page needs another batch before exhaustion
can be asserted. The existing coordinator owns commit and recovery; once it
proves commitment, read the original revision by command ID rather than the
latest cursor. The SCIM store supplies progress only; the provider owner must
separately check it before signing an acknowledgement.

`RequireSSOProviderDeletionManagedMembershipRemovalPolicy` lets an authorized
SSO deletion command check the original managed source before a separate
organization-owned membership withdrawal. Bind the revoked connection version,
retained SCIM User generation and user ID, and exact member incarnation and
contribution version. Call inside original Work after taking the canonical
identity and organization locks, and again in the final fence. Missing or
configured-only connections and missing or rebound User rows do not prove the
retained remove-membership policy. This call changes no resources or access.

`RequireSSOProviderDeletionManagedMembershipSourceRetirementPolicy` checks
the same retained scope for the separate pre-last source retirement command.
It does not accept a last-source command. The organization owner must verify
that a current contribution remains before committing retirement without a
membership change. This SCIM call is read-only.

An authorized SSO worker preparing that command can use
`ObserveSSOProviderDeletionManagedMembershipTarget` to obtain the native
revoked connection version and retained User generation. The exact tenant,
organization, provider, connection, User and permanent cascade must match.
The observation discloses neither payloads nor credentials. A missing or
ineligible target does not establish success; the original protected command
still verifies policy and versions before changing access.

For an explicit admitted read, select `ExecuteManagedAdmittedRead` with that
issued bearer, the exact tenant and a nonnil `scim.ProtocolAdmission` gate.
Only User Get and List are selected. The gate runs once after current native
bearer authentication and operation authorization, before resource I/O, and
receives the selected native service's configured service-account actor and
tenant. It receives no bearer material or request-selected identity. The root
protocol retains the remaining original authority and parent/request deadlines,
normalizes gate denials including bounded 429 retry metadata, and withholds
output after cancellation or expiry. The gate is borrowed synchronously, must
honor its context and retain no invocation or detached work. Ordinary managed
provisioning stays unchanged; this adds neither a quota engine nor HTTP routes,
search, discovery, Groups or writes to the admitted selection.

`ExecuteManagedAdmittedUserSearch(ctx, tenant, request, gate)` separately selects
only UserSearch for the actual issued bearer and exact tenant. Existing bounded
SearchRequest parsing, current native bearer/operation authority and query
validation precede the required gate's one invocation. It receives the same
private configured service-account client and tenant before any User resource
read or disclosure. Root original deadlines, redacted denials/retry metadata,
descendant-context reentry and final disclosure fences remain in force. The
existing complete scoped primary snapshot and root filter/sort/page/projection
semantics are reused without new SQL, query translation, migration or storage.
Ordinary provisioning and admitted Get/List remain unchanged; mixed/Group search,
HTTP routes, quota composition and writes are not selected.

`ExecuteManagedAdmittedGroupRead(ctx, tenant, request, maximumMembers, gate)`
separately selects only Group Get and List for an actual issued managed bearer
in the exact tenant. `maximumMembers` is trusted deployment composition, not
request input; select 0..`scim.DefaultGroupMembers`, where zero permits only
empty Groups. Install the existing `GroupsMigrationSource` before selecting
this profile. The authorized managed provisioning runtime supplies the unchanged
native Group store and the configured service-account client and tenant.
The required synchronous gate runs once after current bearer/operation
authority and before Group Get/snapshot or projection. Root original deadlines,
redacted denials/retry metadata, reentry and final disclosure fences apply.
The gate must honor its context, retain no invocation/context and start no
detached work. Filter, sort, exact snapshot totals, pagination, projection and
version semantics retain their existing owners. This does not enable ordinary
managed Group execution, Group search/writes/discovery, a quota engine, new SQL
or HTTP routes; User admission and provisioning selections are unchanged.

`ExecuteManagedAdmittedRootSearch(ctx, tenant, request, maximumMembers, gate)`
selects only mixed root Search. A currently issued managed bearer must be
allowed by both `identity.scim.search` policy decisions, on the
`identity.scim.user` and `identity.scim.group` resources. The configured client
passes one admission after native query planning. Both partitions are scoped
to the original connection and preflight their combined count and bytes before
resource decoding in one read-only repeatable-read transaction. Install the
same Groups history and select the same explicit member ceiling as Group Search.
The ordinary and admitted single-resource entry points do not enable mixed
Search.

`ExecuteManagedAdmittedGroupSearch(ctx, tenant, request, maximumMembers, gate)`
separately selects only GroupSearch for an actual issued current managed bearer
and exact tenant. It uses the same trusted explicit member ceiling and existing
Groups migration/store as Group reads. Bounded SearchRequest and Group query
validation/current authority precede one required gate with the private
configured client and tenant, before the existing scoped primary snapshot.
The gate must honor its context, retain no invocation or detached work and
invoke no protocol execution. Root original deadlines, redacted denials/retry
metadata, reentry and final disclosure fences remain in force. No new SQL,
migration, translation, HTTP route, mixed/User search or write is added;
ordinary provisioning and admitted Group Get/List remain unchanged.

`ExecuteManagedAdmittedGroupCreate(ctx, tenant, request, maximumMembers, gate)`
separately selects only Group Create for the issued managed bearer and exact
tenant. It uses the same trusted member ceiling and existing native Groups
migration/store as Group reads. Current bearer/operation authority and bounded
root Group/schema/member validation precede the required gate's one invocation,
before mapping or command effects. The gate receives the configured native
service-account client and tenant, must honor its original context, and must
retain no invocation/context or start detached work. Root original deadlines,
redacted denials/retry metadata, reentry and final disclosure fences apply.
The existing native Store retains its request-key policy and original command
replay; a matching explicit key returns the original Group and metadata without
another projection, command, audit or outbox effect. Typed User and Group member
references must exist in the exact connection at commit and are never modified
or traversed. This adds no SQL, migration, mapping/retry owner, HTTP route or
other Group write. User Create and Group read selections remain unchanged.

`ExecuteManagedAdmittedGroupReplace(ctx, tenant, request, maximumMembers, gate)`
separately selects only conditional Group Replace for the issued managed bearer
and exact tenant, rejecting caller request keys. The same trusted member ceiling
and existing native Groups migration/store apply. Current bearer/operation
authority, required strong `If-Match` and bounded complete Group/member validation
precede the required gate's one invocation, before canonical preparation, mapping
or protected effects. The gate receives only the configured native client and
tenant, must honor its original context, and must retain no invocation/context
or start detached work. Root deadlines, redacted denials/retry metadata, reentry
and final disclosure fences remain controlling.
Omitted writable fields and members are replaced, not merged. The existing
coordinator retains one original command for the canonical scoped request in a
separate Group Replace domain. Equivalent headerless retry returns its original
Group and ETag without another generation, audit or outbox effect. Changed input
with a stale ETag cannot replay that original result. Typed User and Group members
must exist in the exact connection at atomic commit; references are never
traversed or modified. No SQL, migration, replay owner or HTTP route is added;
User/Bulk and ordinary Group request-key behavior remain unchanged.

`ExecuteManagedAdmittedGroupPatch(ctx, tenant, request, maximumMembers, gate)`
separately selects only conditional Group Patch for the issued managed bearer
and exact tenant, rejecting caller request keys. The same trusted member ceiling
and existing native Groups migration/store apply. Current bearer/operation
authority, bounded Group PatchOp and required strong `If-Match` validation precede
the required gate's one invocation, before canonical preparation, mapping or
protected effects. The gate receives only the configured native client and
tenant, must honor its original context, and must retain no invocation/context
or start detached work. Root deadlines, redacted denials/retry metadata, reentry
and final disclosure fences remain controlling.
Ordered patches preserve typed member integrity and fresh remove/add semantics;
referenced resources are never traversed or modified. The existing coordinator
retains one original command for the canonical scoped request in a separate
Group Patch domain. Equivalent headerless retry preserves its original Group,
ETag and no-op metadata even after a later write, without another command, audit
or outbox effect. Exact no-op keeps the projection generation unchanged while
retaining its original command, audit and outbox event. Native CAS and durable
denial audits keep their existing owners. No SQL, migration, replay owner or
HTTP route is added; User/Bulk, Group Replace and ordinary Group request-key
behavior remain unchanged.

`ExecuteManagedAdmittedGroupDelete(ctx, tenant, request, maximumMembers, gate)`
separately selects only conditional Group Delete for the issued managed bearer
and exact tenant. The same trusted member ceiling and existing native Groups
migration/store apply. Current bearer/operation authority and bounded target,
required strong `If-Match`, empty-body and query validation precede the required
gate's one invocation, before command preparation or protected effects. The
gate receives only the configured native client and tenant, must honor its
original context, and must retain no invocation/context or start detached work.
Root deadlines, redacted denials/retry metadata, reentry and final disclosure
fences remain controlling.
The existing canonical deletion owner retains one original command for the
exact scope, target and precondition. Headerless retry and an optional
`IdempotencyKey` alias return the same empty 204 under current authority and
admission, without another tombstone, command, audit or outbox effect. An alias
cannot retarget the original deletion. Atomic CAS deletes only the selected
Group projection; User members, nested Groups and organization membership
remain unchanged. No SQL, migration, selection marker, replay owner or HTTP
route is added; User/Bulk and ordinary/other admitted Group behavior remain
unchanged.

`ExecuteManagedAdmittedCreate` separately selects only User Create with the
issued managed bearer, exact tenant and required `scim.ProtocolAdmission` gate.
Existing root request/schema validation and current native bearer/operation
authority precede its once-per-attempt gate, before mapping or command effects.
The gate receives only the selected native service's configured service-account
client and tenant. Denial, unavailability, cancellation or deadline expiry
produces no protected effect; a bounded positive quota wait retains its redacted
429 retry metadata. A later allowed attempt uses the same canonical native
write and original command/replay authority, rather than a new admission owner.
Root original deadlines and late-result disclosure fencing remain controlling.
The gate is synchronous and must honor its context, retain no invocation or
context and start no detached work. This adds no limiter, HTTP route, SQL or
migration, other selected operation, or change to ordinary managed provisioning
or admitted reads.

Managed Delete uses the connection's persisted `RemoveMembership` policy. The
same transaction tombstones the selected SCIM User resource and retires only
its current organization membership contribution. The last active directory
source can remove directory-owned membership and revoke its scoped authority;
local membership and other sources remain intact. This does not delete or
suspend the global user. The organization owner's directory membership migration
must be installed before selecting this profile. Other managed writes and HTTP
mounting are not included.

`ExecuteManagedAdmittedDelete` separately selects only conditional User Delete
with the issued bearer, exact tenant and a required `scim.ProtocolAdmission`
gate. Current native credential/operation authority and root target/strong
`If-Match` checks precede its once-per-attempt gate, before command or receipt
effects. The gate receives the exact configured native client, not a caller's
identity. Redacted quota denial retains its bounded positive retry delay and
performs no protected effect. Allowed deletion still uses the existing atomic
User tombstone and exact membership-source withdrawal; headerless retry returns
the original 204 without another write. Original deadlines and disclosure fences
remain controlling. The borrowed synchronous gate must honor its context and
retain no invocation/context or detached work. This selection adds no limiter,
SQL, migration, lifecycle, HTTP route or caller-key semantics, and ordinary
provisioning and admitted Create/read selections remain unchanged.

`ExecuteManagedAdmittedPatch` separately selects conditional User Patch with
the issued bearer, exact tenant and configured client. It rejects caller
request keys. Once current authority, strong `If-Match`, the bounded PatchOp
and the gate admit the call, the canonical scoped request selects one original
command. An equivalent retry returns the original resource and ETag without
another write. Different input with a stale ETag still fails the original CAS.
The underlying projection, audit, outbox and recovery retain their owners.

A managed PATCH that makes the live projection inactive applies the persisted
`RemoveMembership` policy in the same transaction. Install the Organization
directory membership migration used by managed User DELETE before enabling
this path. Only the exact current directory contribution can be retired; the
global user and independent local or other-source access are unchanged.
Setting `active: true` or patching unrelated fields does not grant membership.

`ExecuteManagedAdmittedReplace` separately selects conditional User Replace
with the issued bearer, exact tenant and configured client, rejecting caller
request keys. Current authority, required strong `If-Match` and the bounded
complete replacement precede its once-per-attempt gate. Omitted writable
fields are replaced, not merged. The existing coordinator retains one original
command in a private Replace namespace, separate from the unchanged PATCH
namespace. An equivalent headerless retry returns its original User/ETag after
the current version changes, without another generation, audit or outbox effect.
Ordinary managed execution still rejects Replace; configured and Bulk behavior,
SQL, migrations, original deadlines and root disclosure fences are unchanged.

`NewGroupBulkService` explicitly selects Group Bulk **admission**. Apply the
kernel's `CanonicalSCIMBulkRequestMigrationSource` and this module's
`BulkAdmissionMigrationSource` before calling `Admit`. A bounded input and a
proved response byte ceiling are required before the request obtains custody.
The same protected transaction commits one parent, all allocated child IDs,
their exact dependencies and the planned component order, plus the admission
audit and outbox effect. Newly prepared admissions record
`identity.scim.bulk_admit`. Existing preparations retain their original
`identity.scim.bulk` action; retry does not rewrite or duplicate it. Upgrade
all processes sharing Group Bulk admission storage before accepting new
preparations: older binaries cannot resume the new preparation version.
A matching retry recovers the same parent and bound.
An optional key aliases that parent; using it for different input conflicts.
Admission itself executes no child and is not a Bulk response. Ordinary Users
and Groups, HTTP routing and discovery still do not enable Bulk.

`NewBulkService` explicitly selects mixed native Bulk on the same configured
connection. Use the same migrations as for Group Bulk and the existing native
Users migration. It accepts acyclic User creates, conditional replace/PATCH,
and conditional delete alongside the supported Group operations. Apply
`BulkGroupMutationMigrationSource` for either resource type before executing
mutations; the historical column name remains unchanged. A child referring
to a User by typed `bulkId` cannot run until the original User command commits.
Cycles containing Users remain unsupported. The Group-only constructor does
not accept a User operation. Select mixed Bulk only when every executor for
that connection can resume mixed requests.

For fresh User address create/replace/PATCH and ordinary address-bearing
targets, select `bulk = bulk.WithUserAddresses()`. This copy selects the fixed
address-aware core only for newly allocated Schema4 preparations. Existing
Schema1/2/3 custody retains its exact old parser, execution core, allocation,
response bound and terminal results. Even when new response planning overflows,
only an authenticated existing older preparation can recover its original
valid plan; a fresh rejected request obtains no custody. Default constructors
stay on the old core, and unselected or older readers reject Schema4. Upgrade
all readers on the connection before selecting addresses. The existing
encrypted kernel preparation and native child transaction remain the only
owners; there is no new SQL, migration, registry or HTTP route.

For fresh Bulk operating on ordinary Users with `title` or `userType`, select
`bulk = bulk.WithUserEmployment()` instead. This fixed core includes addresses
and the two descriptive employment strings. New admissions use sealed Schema5;
existing Schema1/2/3/4 preparations retain their exact prior meaning, including
invalid employment paths. Default and address-only executors reject Schema5.
Upgrade every reader before selecting it. The last explicit core selector on a
copied `BulkService` wins; it never changes an already retained preparation.
The original current authority, conditional ETags and atomic native child
transaction remain in force. This does not select managed Bulk or map
employment values into identity attributes, memberships or authorization roles.

Call `BulkService.ExecuteBulk(ctx, request)` to admit and drive the existing
native graph in dependency order within the configured request deadline. It
resumes from retained checkpoints and returns only the full, currently
authorized response in original request order. An interrupted call may have
committed earlier children; retry the same body and optional key rather than
constructing a new request. This is a native entry point, not a Bulk HTTP
route or discovery switch.

For a persisted managed connection, call
`ManagedConnectionService.ExecuteManagedGroupBulkProtocol` with the trusted tenant,
issued bearer, original Bulk request, stable `ManagedGroupBulkPolicy` and explicit
admission gate. Apply the same Users, Groups and Bulk migrations before using
this method. The gate sees only the authenticated client and tenant and runs
before initial effects or replay. An exact admitted retry resumes or returns
the original result; a retired bearer cannot recover it. User children are
rejected before durable admission. The method does not enable HTTP or discovery,
and ordinary managed routes are unchanged.

Select `ManagedConnectionService.ExecuteManagedGroupAndUserDeleteBulkProtocol`
when the managed executor may also process acyclic User DELETE. Install the
Organization directory membership, membership successor, team role successor,
and `ManagedSCIMMembershipSuccessorMigrationSource` histories before enabling
this profile. Keep the existing Group-only method to reject every User child.
User create, replace, PATCH and cycles involving a User remain unselected.

A managed User child withdraws only its exact directory source; SCIM tombstone,
protected effects and the Bulk checkpoint commit with that withdrawal. Local
and other-source authority keep their own lifecycle. A retry of an incomplete
graph can continue after earlier withdrawals only through the durable committed
prefix and within the original admission deadline. The coordinator's current
feature-recovery policy must allow reading each exact committed User child;
this lookup never supplies new mutation authority. Terminal responses still
require a current issued bearer and per-operation authorization.

Use `ManagedConnectionService.ExecuteManagedBulkProtocol` and
`ManagedBulkPolicy{Group: groupPolicy, UserCreate: true}` to select acyclic
User POST alongside Groups. `UserDelete` is independent and requires the
successor histories above. The existing managed field mappings apply to User
POST, and Group members may forward-reference its allocation. The identity,
projection, audit, outbox and checkpoint share the original child Work; no
organization membership or verified identifier is inferred. PUT, PATCH and
cycles involving Users remain unselected. Enabling POST does not change the
exact retry identity of older Group and managed DELETE requests.

Use `ManagedConnectionService.ExecuteManagedBulkWithUserReplaceProtocol`
with the same policy to select acyclic conditional User PUT. Install the
Organization `ManagedSCIMMembershipReplaceSuccessorMigrationSource` after
the DELETE successor history before selecting it. Explicit `active:false`
retains the original source withdrawal and its organization successor in the
child Work. Ordinary replacements keep their existing omission and stale
version behavior, with no membership grant or withdrawal. A later child uses
only the authenticated committed prefix to advance the original organization
version; it does not renew the original credential or deadline. User PATCH
and cycles remain unselected. Graphs without User PUT keep their old retry
identities even when this option is enabled.

Use `ManagedConnectionService.ExecuteManagedBulkWithUserMutationsProtocol`
with `ManagedBulkUserMutations{Patch: true}` to independently select acyclic
conditional User PATCH. Set `Replace: true` in that selection only when PUT is
also wanted; `ManagedBulkPolicy.UserCreate` and `UserDelete` stay independent.
The older methods do not select PATCH. Before enabling it, install Organization
`ManagedSCIMMembershipPatchSuccessorMigrationSource` after the DELETE and Replace
successor histories. Keep those schemas and the applicable selections available
on every executor for original retries. This native selection mounts no HTTP
route or discovery and does not permit cycles containing Users.

PATCH freezes the root protocol's complete canonical intent, original strong
child version and source-bound withdrawal in the existing admitted child
preparation and Work. An advancing deactivation retires only that exact source;
another source or local membership remains. An already-inactive projection keeps
standalone PATCH semantics and does not retire a source even if other fields
change. Ordinary, unchanged and stale PATCH do not create withdrawal successors.
After interruption, only authenticated committed PATCH effects can advance the
original organization version for the next child; credentials, timestamps and
deadlines do not renew. No standalone/headerless PATCH key is created by Bulk.
Enabling PATCH preserves the exact request identity of graphs without PATCH,
including prior Group, User POST, PUT and DELETE requests.

For native standalone managed User PATCH, install the kernel disposition and
provenance histories and the native connection guard, then upgrade every
provisioning writer to `WithStandalonePatchPreparationProvenance`. Only after
the writer upgrade, apply the selected cutover on the same primary. For a new
cutover use `ManagedConnectionStandalonePreparationCutoverCompatibleMigrationSource`;
it also supports the native password-change and signup input-disposition
histories. Keep the original `ManagedConnectionStandalonePreparationCutoverMigrationSource`
in any ledger where it was already applied. Do not apply both sources to the
same primary. The cutover rejects new retained input without provenance, while
exact historical replay remains supported. On application rollback, retain the
guard and annotated writers. This does not erase historical rows, prove legacy
absence, or authorize settlement.

For an already-authorized deletion dispatcher, install the kernel legacy
presence index and the exact native cutover guard before selecting
`ObserveConnectionDeletionMaterialReady`. Pass the original pending deletion
scope and its current clear hold revision. The bounded read-only primary
snapshot checks native material dispositions, retained input with known
connection provenance and ambiguous legacy custody for the tenant. A matching
known sibling is not part of this connection; unknown tenant custody blocks
readiness because the original connection cannot be resolved.

A positive result applies only to the observed snapshot. It grants no
authority, writes no acknowledgement, and does not settle the deletion.

After installing `ConnectionDeletionSCIMAcknowledgementMigrationSource`,
select `WithConnectionDeletionSCIMAcknowledgements` with dedicated keys and
retain their history for original-key recovery. A current SCIM administrator
can call `AcknowledgeConnectionDeletionSCIM` for the exact pending deletion
and clear hold revision. The native transaction independently repeats the
material checks above under its own authority and holds, including the final
commit check. A lost commit can be reconciled with the same scope and original
key without re-signing or mutating custody. The checkpoint acknowledges
only local SCIM material; the connection and deletion cascade remain pending.

After all four phases of `ConnectionDeletionSettlementMigrationSource` are
installed, opt in with `WithConnectionDeletionSettlement`. This selection
also requires the existing standalone preparation disposition configuration
and the independent SCIM, organization, SSO and audit acknowledgement key
histories. A current SCIM administrator calls `SettleConnectionDeletion`
with the exact original pending deletion scope, current clear hold revision
and a stable request key. Use the same scope and key to reconcile an unknown
outcome. The transaction verifies the four retained approvals and actual
material disposition before committing the terminal connection and cascade,
protected audit and one terminal event. The read-only readiness result alone
cannot authorize this change. Retrying the original deletion admission still
returns its original pending-admission result, not a second terminal effect.

The applicable User record update, projection, child checkpoint, protected
audit and lifecycle effect commit together. A no-op PATCH keeps its original
ETag. DELETE tombstones only the connection-scoped SCIM projection, not the
identity record. An exact retry returns its original outcome despite later
projection changes. Missing targets and missing or stale preconditions retain
their original `404`, `428`, or `412`. A duplicate username retains `409` with
`scimType=uniqueness`. If a started acyclic child rolls back and its abort is
confirmed, the original child retains `503` and no successful projection or
lifecycle effect. A caller's unknown outcome gives no evidence of a child
failure. An exact retry of an aborted child reads its terminal result instead
of repeating the write. A dependent child retains `424` only after its
dependency is confirmed to have failed.

To retain the exact `scimType` of acyclic resource validation errors emitted
as `400` before Prepare, apply `BulkTypedValidationMigrationSource`'s expansion and
then use `service.WithTypedValidation()` on the connection's Group-only or
mixed Bulk service. Apply the constraint validation in a later migration;
there is no backfill. Upgrade every process that executes or reads this
connection's Bulk results before relying on typed results. Older readers
continue to read existing results, but return `503` rather than mislabel a
new typed result. The opt-in does not change admitted command identities,
enable HTTP or discovery, or put a reserved identifier on a failed create result.
The same profile settles malformed User and Group create declarations and
planner-invalid PATCH paths under the declared resource permission. A symbolic
PATCH still waits for its original predecessor; a confirmed predecessor
failure takes precedence over the PATCH validation error.

Unsupported child methods require only Bulk permission. They cannot mutate
the declared resource or include its Location in the result. A supported
symbolic target declaration still waits for its original predecessor:
confirmed failure retains `424`, otherwise a ready child retains
`400 invalidValue` unless cutoff skips it.

For transport integration, use the same `BulkService` as the owner of
`ExecuteBulkProtocol` and `ReadBulkServiceProviderConfig`. Each requires a
bounded admission gate, called once after native authentication and policy
and before either execution/replay or discovery output. The gate receives
the configured client and resource tenant, never the bearer. Its bounded
rate denial or outage returns no successful response. The consumer uses
`BulkPolicies` to apply the executor's actual transport limits. The
existing native entry points do not install transport routes or quotas.
When the configured bearer can use Bulk and discovery but no collection
routes, use `ReadBulkOnlyServiceProviderConfig` and `BulkDiscoveryPageMax` on
that same executor. Its discovery reports versioned Bulk child support and
the actual limits without advertising filtering or sorting.

Install the expansion from `BulkSnapshotValidationMigrationSource` before
using this profile with snapshot-dependent validation. A PATCH can retain
`noTarget` or `mutability` from its original prepared resource, without
running a write or changing the result on a later retry. The expansion adds
one finite denial code without backfilling checkpoints. Older readers keep
reading existing codes but reject the new result instead of mislabeling it.

Install `BulkChildExecutionMigrationSource` to call `ExecuteChild` with the
exact original request and a zero-based operation index. This selection runs
acyclic Group children in the retained dependency order. Install the further
`BulkGroupMutationMigrationSource` before sending Group replace, PATCH or
delete children; existing creates need no backfill. The usual Groups schema,
exact `If-Match` and permission rules apply. An unstarted child requires the
parent's original authority to remain live; retry does not renew it. The
replacement, PATCH or deletion uses its first encrypted Group snapshot even
if another writer later changes the Group. Projection, original kernel
journal, outbox, protected `identity.scim.bulk_apply_child` audit and result
checkpoint commit together. Replay returns the original 201 or 200 and ETag,
or the empty-version 204 for delete, to a caller currently authorized for the
exact operation and target. A no-op PATCH retains its original ETag. A stale
version denial records the original 412 even when the Group had already
changed before snapshot preparation. A missing target records 404; an omitted
`If-Match` records 428 without reading a Group projection. A definitive
protected denial records its result
and counts once, without a Group projection or success outbox event. At a
positive `failOnErrors` threshold, the failure transaction also skips every
remaining admitted child and appends one protected audit per skip. A skipped
child has no operation status, resource identity or version. For an acyclic
Group child, a predecessor without a known result retains a dependency block,
not an operation failure. Re-select the child when the predecessor settles.
A confirmed failed dependency retains 424 under the original child and counts
once. A successful resolution resumes the original child, or records an
audited skip if cutoff is already active. Unknown outcomes
do not count as failures; retry the same request and index to recover the
checkpoint when it is known. Call `ReadResult` with the exact original request
to read the complete response once all retained children have settled. The
read neither admits requests nor attaches retry keys. `scim.ErrBulkIncomplete`
means no terminal response is available; it returns no partial bytes. Calling
either member of a retained all-Group create cycle executes the whole cycle
atomically. It resolves the original final IDs before writing and checks the
within-cycle Group references before committing. An unresolved external
predecessor blocks the whole cycle without counting a failure. Re-select either
member after the predecessor settles: success resumes the whole cycle or
audits a skip for each member if cutoff is active. A confirmed predecessor
failure records an original 424 for each member, even after cutoff. A confirmed
member denial also records one 424 per member; any new cutoff takes effect
after the whole component is counted. An uncertain database or commit
acknowledgment returns no provisional result; retry the same request to read
settled checkpoints. If an older native writer recorded a denial without settling
its child checkpoint,
retry that child with `ExecuteChild`. Reconciliation uses current authority
and preserves the original denial and security audit. Other cyclic operations
and mixed User/Group execution remain unsupported.

## Composition

1. Borrow one **primary** `go-postgres` pool. Apply the existing owners' forward
   histories through the deployment's migrations runner: identity base plus
   request-key/prepared-input, canonical request-key aliases, user-status epochs
   and explicit directory-authority schemas,
   organization plus credential authority,
   authorization scoped epochs, audit, root outbox and identity outbox binding.
   Append this module's `MigrationSource` at a permanently allocated version,
   then `UsersMigrationSource` at a later permanent version before activating
   Users mutation support. Neither service construction nor bootstrap migrates.
2. Configure an existing service-account principal and policy namespace through
   the authorization owner. Supply its real revision-fenced `authorization.Service`.
   Bootstrap never creates a principal, invents a grant or resets an epoch.
3. Configure an immutable identity `AttributeSchema` and `AttributeProcessor`
   using that same service/policy revision, stable normalization/value callbacks
   and exact native ID validation. Select its nonsecret scalar field names in
   `UserNameField` and optional `DisplayNameField`.
   `ConfigurationID` versions those borrowed callback semantics and must change
   when they change; old configuration identities are never silently re-enrolled.
4. Deliver a high-entropy bearer through the application's secret boundary and
   construct `NewConfiguredCredential`. Give `NewService` the resulting opaque
   credential, fixed tenant/organization/provider/connection, credential expiry,
   initial version one, exact `GlobalAuthorityID`, bounded policy/limits,
   coordinator/request-key configuration and a local secret-envelope keyring.
   Construction performs no IO or callbacks.
5. Explicitly call `InitializeConfiguredConnection`. It is create-only configured
   bootstrap, **not** `scim.ConnectionService`. An identical repeat returns the
   original command outcome; changed, inactive, revoked or deleted state denies.
6. Call the one `Execute` surface with ordinary `scim.Request` values. Consumers
   supply no domain stores, SQL glue, Boolean authority proofs or replay engine.

```go
credential, err := scimpostgres.NewConfiguredCredential(credentialID, bearer, lookupKey)
if err != nil { return err }
config.Credential = credential
service, err := scimpostgres.NewService(primary, config, localEnvelopeKeys)
if err != nil { return err }
initialized, err := service.InitializeConfiguredConnection(ctx)
if err != nil { return err } // inspect initialized.Outcome on ambiguity
_ = initialized
created, protocolError := service.Execute(ctx, scim.Request{
    Operation: scim.UserCreate,
    Credential: bearer,
    ContentType: "application/scim+json",
    IdempotencyKey: clientRetryKey, // optional; never server-generated for a caller
    Body: document,
})
if protocolError != nil { return protocolError }
_ = created // detached SCIM JSON, Location and ETag
```

These names refer to trusted deployment values, not an alternative application
implementation of authentication or persistence. The complete compiled native
consumer is in the integration tests and uses genuine owner schemas/adapters.

### Explicit Groups selection

Append `GroupsMigrationSource{Base: usersHistory, Version: permanentGroupsVersion}`
after the installed Users history, using the same migration runner. This adds
one empty `scim.groups` table; it changes no identity, organization or existing
User data. Run it before routing any Groups operation to the new profile. The
older Users service remains usable without selecting or advertising Groups.

```go
groups, err := scimpostgres.NewGroupsService(service, scim.DefaultGroupMembers)
if err != nil { return err }
createdGroup, err := groups.Execute(ctx, scim.Request{
    Operation: scim.GroupCreate,
    Credential: bearer,
    ContentType: "application/scim+json",
    IdempotencyKey: clientRetryKey,
    Body: groupDocument,
})
if err != nil { return err }
_ = createdGroup
```

`maximumMembers` is explicit: zero allows only empty Groups; the reference
ceiling is 10,000, further constrained by the runtime's body/attribute budgets
and the native 128 KiB stored-resource ceiling. Group names and `externalId`
are not unique. Use a retry key to retain a Group creation: a repeated
headerless create is a new command and may create another Group with the same
name. Headerless Group DELETE uses the existing canonical command owner and
retains its original empty response independently of tombstone retention.

The root `GroupMapper` is pure representation. At commit, the native store
checks every exact member ID and declared User/Group type in the same complete
connection partition, under the same connection lock used by User and Group
writers. A URI is not existence proof. Missing, deleted, wrong-type or
cross-connection members deny the entire change with a redacted `invalidValue`
result retained by the kernel. No partial member update commits. Nested Groups
are references only: they are not traversed, remotely fetched or treated as
team/role/organization authority. Reference cycles are permitted; deleting a
Group changes no member or referring resource, so retained references can
become dangling. Group Get does not follow those references.

Group writes atomically commit only their projection/generation, real audit,
outbox and kernel result. They do not create a kernel user, change global user
status, reconcile organization membership or implement SSO synchronization.
Group PATCH no-op preserves the resource, ETag, time and generation while
recording its accepted audit/outbox; effective updates use exact native CAS.
Original success and failure replay, uncertain COMMIT handling and current
authority checks use the same owners as Users, not a Group outcome journal.

### Configured source evidence for SSO

`GroupsService.ObserveDirectorySource` is a trusted composition read for the
exact installed connection. The returned evidence does not authorize a sync.
Add its `Field` to the original SSO team-membership child command, then use
`RequireDirectorySource` in Apply and `RequireDirectorySourceAtCommit` from
the registered owner's final check after verifying the original command.
Both checks borrow the existing identity Work and retain the original
deadline. A different connection cannot supply evidence even when it uses
the same service account. This API does not commit, start generations, map
groups, or imply any permission to mutate organization memberships.

For selected SSO directory-sync Start, bind the same original source field
alongside the exact connection, provider and organization intent. Invoke
`RequireDirectorySyncStartSource` during Apply and the final commit check
of the authorized human Start. Both calls fence the configured connection;
pending deletion or an expired observation prevents the new generation.
The provisioning actor remains distinct from the administrator.

Select `ManagedConnectionService.DirectoryGroupsSource(ctx, scope)` to compose
the direct Group-to-User SSO worker with an installed active managed connection.
The handle needs no provisioning bearer and cannot execute the Group or Bulk
protocol. Mixed User/role successor processing is not supported by this handle.
Existing directory observation and Apply/final checks
still prove the current source, edge and their original deadline. Reselect
after changing the configuration or rotating credentials; the old handle
cannot observe the successor or a deletion-pending connection.

For cleanup after a standalone managed deletion, the SSO owner binds the
fields returned by `PendingDeletionFields` to its registered cleanup command.
Call `RequirePendingDeletion` in Apply before locking the SSO generation and
again in the final commit check. It locks the exact pending SCIM admission in
the current Work without requiring a live SCIM bearer. The SSO owner still
checks current administrator authority and proves the original batch outcome.
This guard never settles jobs, issues an acknowledgement, or closes deletion.

For deletion-scoped directory-work status, the trusted SSO composition owner
can call `ManagedDirectoryStartSource.ObservePendingDeletion(ctx, scope)` on
the selected source. It reads one bounded primary snapshot without row locks
and requires the same exact original pending admission and SSO consumer-v1
manifest as the Work guard. A live, absent, foreign, changed or malformed
admission, canceled read or unavailable primary fails closed. The SSO owner
must separately authorize the current human around its status read; this is
not an unauthenticated handler or provisioning authorization. Success is not
an acknowledgement, closure or detachable durable proof, and does not replace
`RequirePendingDeletion` for a later mutation. No new migration is required.

For a direct Group-to-User change, also bind `DirectoryGroupEdge.Field`
to the child. Use `RequireDirectoryGroupEdge` and
`RequireDirectoryGroupEdgeAtCommit` in place of the source-only fences.
They retain the same original source authority and connection writer lock,
require a known scoped Group and User, and require the stored User projection
to identify the child target. Adds require an exact live edge; withdrawals
accept explicit absence or a retained Group tombstone, or, with the
inactive-User selectors described under the discovered withdrawal profiles
below, an edge the Group still lists to an inactive or tombstoned User. The
API does not traverse nested groups or write a membership or cursor.

The User deprovisioning child instead binds `DirectoryUserDeprovisionEvidence`
and uses `RequireDirectoryUserDeprovision` and its final check. A live User
must be explicitly inactive at the selected revision. A deleted User must
have the retained tombstone for the exact delete revision. Both require the
source's stored local target, the original connection evidence and the
registered User child. These checks do not select a disposition, mutate
membership, or suspend an identity. SCIM User CRUD alone retains its
existing projection-only behavior.

When the selected SSO child also changes directory-owned organization
membership, bind `DirectoryUserMembershipEvidence.Field` to the original
command. An explicitly active revision uses the User admission operation;
explicit inactivity or a retained delete tombstone uses deprovisioning.
`LockDirectoryUserMembership` holds the existing directory authority,
organization and SCIM connection locks in that order and verifies the exact
stored User before returning the lock to the organization writer. Propagate
errors. Recheck the organization effect and call
`RequireDirectoryUserMembershipAtCommit` during the original final phase.
It recognizes only that Work's own organization successor and never extends
the source observation lifetime. Group fences and standalone User CRUD stay
unchanged. The caller owns admission policy, generation and command recovery.

To carry authority into the next child of the same admitted batch, install
the organization's `DirectoryMembershipSuccessorMigrationSource` and record
the successor in the original User Work. After authorized kernel receipt
recovery, pass the original sealed observation, exact User resource and
receipt to `AdvanceDirectorySourceAfterUserCommit`. Only the organization
version changes. The source, actor, connection, other epochs and all original
times stay unchanged. The next child's existing Apply and final fences still
check live authority. This API does not authorize replay of a historical
prefix or renew an expired observation.

### Explicit directory role source

For opt-in team-role permission checks, first take a current
`ObserveDirectorySource` and pass it to `ReadDirectoryGroupRoleEdges`.
The batch verifies up to 128 direct Group/User edges, exact stored local
identity mappings and the original connection in a single primary
statement. An absent edge, deleted projection, mapping mismatch, or
explicitly inactive User is not eligible. Unknown source state, corrupt
storage, or expired evidence returns no usable results. Keep the original
validity bound and do not cache results. This is not an SSO provider or
mapping-policy decision.

For drift inspection, `ReadDirectoryGroupEdgeStates` uses the same bounded
primary read but distinguishes a proven absence from a missing projection or
changed identity link. A still-present edge to an inactive or deleted User is
reported separately, not treated as automatic removal authority. The legacy
role query still returns true only for a live exact edge to an active User.

`ReadDirectoryUserStates` reads up to 128 mapped source Users in one snapshot
under the original observation. It returns explicit active, inactive or
retained-deletion states with exact revisions. A missing or changed mapping
or an omitted activity flag returns an unproven entry, never a reason to
withdraw a local grant. A failed read returns no usable report.

`ReadDirectoryUserInventory` discovers the configured connection's retained
Users without prior IDs, using the same original source observation. The
primary repeatable-read inventory includes explicit active/inactive Users,
canonical retained deletions, and unproven activity. It preserves each exact
resource ID, persisted local user ID, state, native revision, resource generation
and last command ID. Live ETags and command IDs need not be equal; an unproven
activity state has no state revision. None is a collection revision.

Supply a positive `scim.SnapshotBudget` within the configured snapshot limits.
`Resources` counts every retained User row, including tombstones, and `Bytes`
counts their stored Resource JSON bytes before decoding. A count or byte excess
returns `Complete=false` with no Users, not a prefix. A complete empty inventory
is only an observation, never withdrawal authority. Both complete and
over-budget results require a fresh owner recheck within the original deadline.
This adds no synchronization generation, cursor, finalize operation, HTTP route,
background runner or permission decision.

For a bounded Group preview, `ReadDirectoryUsersByResourceIDs` instead reads
only an explicit list of 1..128 distinct canonical User resource IDs. Supply
the original observation, its exact `DirectorySourceEpoch` and a configured
`scim.SnapshotBudget`. Install `DirectorySourceEpochMigrationSource` first.
Found entries preserve input order and the same native classification and
identity metadata as the whole inventory. Missing IDs are omitted and remain
unproven; they never establish deletion or withdrawal authority. `Complete`
means exhaustive only for that explicit list, never the whole connection.

Here `Resources` bounds the requested list, while `Bytes` counts only found
requested Resource JSON bytes before decoding. Unrelated Users are not read
and consume no budget. Resource or byte overflow returns zero inventory and
nil error after the same authority and epoch checks, never a prefix. Invalid
IDs, duplicates or invalid configured budgets return an error. Original scope,
connection version, epoch, current owners and the original deadline must all
remain valid, including on overflow; malformed retained storage fails closed.

`DirectoryGroupPreviewReadLens.ReadUsersByResourceIDs` uses that targeted read
with the restored Group continuation's exact original observation and epoch.
It does not expose a mutation-capable observation or renew source freshness.
Use the existing whole-inventory read only when the complete connection's
retained Users fit its budget; that reader's behavior is unchanged.

`ReadDirectoryGroupInventory` discovers the same configured source's retained
Groups without prior Group IDs. Supply the original `DirectorySourceObservation`
and a positive `scim.SnapshotBudget` within configured limits. Its primary
repeatable-read snapshot preflights an ordered count+1 prefix and raw stored JSON
bytes before decoding. Both complete and over-budget results require a fresh
owner recheck within the original deadline, without renewing source authority.
Count or byte excess returns `Complete=false` with nil `Groups`, never a prefix.
Read, storage or authority failures return no usable inventory.

Each Group preserves its exact resource ID, native generation and last command
ID. `Deleted` identifies only an explicit retained canonical tombstone; its
revision is the quoted delete command. A live Group retains its canonical ETag,
which need not equal its last command. `Members` contains validated direct
resource references with exact `User` or `Group` types, not local identity links
or effective grants. Nested Groups are not expanded. Use
`ReadDirectoryGroupEdgeStates` to verify an exact local User link and current live
direct membership before using the existing fenced effect owners. Inventory
values redact formatting and reject JSON serialization to avoid accidental
identifier disclosure. An empty Group, a complete empty inventory, or an omitted
Group is not removal authority. There is no collection revision, cursor,
scheduler, new route, schema, repair, permission or event owner.

For a role-bearing child, bind the original source, Group edge and exact
organization grant/role fields. `LockDirectoryGroupRole` orders the
directory, organization and source checks before the organization's role
update. Keep the original lock for `RequireDirectoryGroupRoleAtCommit`
after rechecking the organization effect. It accepts only this Work's
organization successor, not refreshed or guessed source authority. No
route, scheduler, cursor or audit owner is added; ordinary Group
reconciliation keeps its original behavior.

For a discovered absent-edge role withdrawal that requires a currently active
User, append `DirectoryGroupRoleActiveWithdrawalField(edge)` to the original
command's existing source, edge and organization grant/role fields. The selector
accepts only canonical IDs and `Present: false`. Both the original role Apply
and final connection-locked Work require the exact known User mapping, a live
User projection, and an explicitly stored Boolean `active: true`; missing,
null, inactive or tombstoned User activity cannot authorize this profile.
Retain this selection in the caller's original sealed command, not a transient
preflight flag. It grants no source or role authority. Without the selector,
ordinary removal retains its existing inactive/tombstone behavior.

For a discovered ordinary Group edge that must retain active User authority,
append `DirectoryGroupActiveWithdrawalField(edge)` to the original sealed
command. The selector only accepts an absent edge. The native ordinary Apply
and final checks require the exact User mapping and explicit stored
`active: true` under the existing connection lock. Never combine this selector
with the role selector. Omitting it preserves the ordinary removal behavior;
the field itself grants no source, membership or mutation authority.

Sources usually keep a deactivated or deleted User in its Groups. To withdraw
the ordinary Group contribution of such a User, append
`DirectoryGroupInactiveUserWithdrawalField(edge)` for the removal edge
(`Present: false`) to the original sealed command. The native Apply and final
checks then require the live Group to still list the exact User, the exact
User mapping, and a live User with an explicitly stored `active: false` or a
retained tombstone, under the existing connection lock. A missing or null
`active` attribute, an absent edge, a Group tombstone or a reactivated User
denies. For a role-bearing child, append
`DirectoryGroupRoleInactiveUserWithdrawalField(edge)` instead; it applies the
same checks in `LockDirectoryGroupRole` and `RequireDirectoryGroupRoleAtCommit`.
Never combine an inactive-User selector with an active-User selector or the
other path's selector; it grants no source, membership or mutation authority.

Many sources also remove a deactivated or deleted User from its Groups. For
that absent edge, append `DirectoryGroupAbsentInactiveUserWithdrawalField(edge)`
(`Present: false`) instead, or `DirectoryGroupRoleAbsentInactiveUserWithdrawalField(edge)`
for a role-bearing child. The Apply and final checks then require the edge to
be absent (a retained Group tombstone counts as absent), the exact User
mapping, and a live User with an explicitly stored `active: false` or a
retained tombstone, under the existing connection lock. A listed edge, a
missing or null `active` attribute, or a reactivated User denies. A command
selects at most one inactive-User selector; the listed and absent profiles,
the active-User selectors and the other path's selectors exclude each other.

To continue a mixed batch after role Work commits, install the organization's
role successor migration and record the transition in that original Work.
`AdvanceDirectorySourceAfterRoleCommit` then preserves the original SCIM
seal and deadline while carrying only the exact committed organization version.
After restart, `ValidateDirectorySourceSuccessorPrefix` compares the complete
ordered User and role prefix against the already-observed configured source.
A stale seal is rejected even when the prefix later became current, and
the next child still checks live authority in Work.

## Transaction and retry semantics

The configured bootstrap and every write use the existing kernel command journal
and one protected `Work`: native connection/projection, selected kernel user/attribute effects,
real audit record, lifecycle outbox notification and original result commit
atomically. The kernel owns command reservation, fencing, rollback and ambiguous
COMMIT reconciliation. The native effect's `command_id` is correlation, not a
second lease/outcome journal. Effective replace/PATCH uses the kernel's typed
attribute CAS with its original core version. The SCIM ETag, private projection
generation and core user version are separate values. An exact no-op PATCH
preserves all three and modification time, while still recording its accepted
command, audit and notification. A projection-only update performs no fake core
mutation. Target security uses the real user-status authority epoch, not the
aggregate core version.

A supplied retry key is scoped by the native deployment namespace, exact
connection tuple, actor, tenant and operation. The existing kernel immutable
mapping retains authenticated encrypted original IDs/version/timestamps, the
pre-mutation projection and its independent core/security/generation observations,
exact original authority observations; changed canonical input conflicts.
Matching retries cannot replace expired/changed original evidence for new
effects. Cancelling one transport does not tombstone an otherwise-valid original
observation. Known committed history separately requires genuine current
authority and can remain readable after the old observation expires.
Keep original lookup/fingerprint/envelope keys and callback configuration while
their records remain recoverable. Missing or incompatible historical custody
fails closed. Immutable original preparation plus the authoritative committed
receipt reconstructs the original response after later writes or deletion;
current projection data is not a result-history journal.
Configured headerless creates, replacements and PATCH use ordinary server-owned
command/metadata proposals and no pseudo-client key; a fresh retry is a new
command and username uniqueness still prevents a duplicate user. The explicit
managed Patch/Replace selections above instead retain their original canonical
request through the existing coordinator's separate private namespaces.
DELETE always resolves its scoped
operation/target/If-Match selector through the existing kernel canonical owner.
An optional late retry key aliases that same immutable original command. Changed
full input conflicts rather than allocating another command for the same selector.
Its original empty response survives scoped tombstone expiry; historical ACKs
still require genuine current authority and active kernel target eligibility.

## Authority and security

Bearer comparison is bounded, exact and keyed. No raw bearer is persisted or
returned. Configuration/service diagnostics and JSON do not expose key custody.
The 32..4096-byte RFC 6750 bearer bound and 128-byte credential ID bound are
local admission policy, not protocol mandates or proof of actual entropy.

Each request reads actual active connection/token, global/tenant directory state,
organization credential epoch and scoped authorization epoch. The original
earliest authoritative admission lasts no more than twenty seconds and never
extends token expiry. Earlier caller deadlines separately bound each invocation.
The native feature rechecks/fences these actual owners before effects and commit;
policy callbacks run before transactions, not under row locks. Organization
archive/restore and scoped epoch changes cannot revive an old configured token.
Permission-changing policy updates must advance the configured principal's
scoped epoch atomically through its existing authorization owner; changing a
callback alone cannot substitute for that lifecycle contract.
Get and complete query snapshots read the real kernel user and recheck current
authority before disclosure. A SCIM inactive flag does not make a globally
inactive kernel user readable or writable.
An enabled directory-epoch bump does not by itself permanently revoke the
configured credential; it invalidates stale in-flight admission. Disabled
tenants deny new effects, reads and historical disclosure.

The service borrows its pool, field processor, policy and local keyring; it owns
no background goroutines and never closes borrowed resources. Keep dependencies
alive for all in-flight calls and stop admissions before retiring them. No
automatic migration, retry worker, synchronization or remote provider exists.

## Schema rollout and query boundaries

Install the optional schema before enabling the service. It creates only new
empty `scim` tables and indexes; it does not alter authoritative identity/organization
tables or backfill accounts. The Users successor adds constant-default
`generation` and nullable `deleted_at` metadata to existing projections without
a payload backfill. Its five-second lock timeout fails contended installation
instead of queueing traffic indefinitely. Install it before activating the new
binary; normal migration ownership controls retries. Deployment DDL requires bounded lock/statement
timeouts and normal migration ownership. Existing unmanaged schema collisions
fail; there is no destructive down migration or automatic adoption.

All resource/credential lookups use exact full connection scope and bounded
single-row primary-key queries. Username uniqueness uses the public SCIM
comparison owner, not database collation guesses. The complete canonical key is
retained, including admitted 4096-byte usernames. A nonunique index contains the
connection tuple and a 32-byte SHA-256 comparison digest so an admitted username
cannot exceed PostgreSQL's B-tree entry limit. A database check binds that digest
to the key's UTF-8 bytes; the lookup compares both digest and the complete key,
so different keys sharing a digest do not conflict.

The existing connection row is the synchronization owner for all supported
projection writers. Writes acquire it for update after directory, organization
and policy authority, then check exact scoped uniqueness before kernel creation
in the same READ COMMITTED Work. This deliberately serializes writers within one
connection; their existing context/transaction bounds still apply. Different
connections retain independent scope, and Get does not take this write lock.
Do not write projections directly or bypass this owner: the digest index is not
a unique constraint or an alternate equality policy. The initial schema uses
PostgreSQL's built-in `sha256(bytea)` and `convert_to(text,name)` without an
extension or a custom hashing function.

Stored resources are bounded to 128 KiB before persistence/decoding.
Request/body/query admission remains with the root protocol's
configured limits; multiple bounded PATCH operations may exceed the separate
final stored-resource budget without exceeding the request budget. Reads exclude
scoped tombstones. DELETE clears the live resource and correlation values;
an older binary cannot decode the cleared payload and therefore fails closed
instead of resurrecting it. No destructive down migration is provided.

List/search uses the root protocol's complete bounded fallback, not a second SQL
filter engine. A read-only repeatable-read transaction preflights resource/byte
budgets before decoding and returns one complete scoped snapshot. Users also
check actual kernel eligibility; Groups never infer a kernel identity from a
Group ID. Exhaustion denies the whole query, even `count=0`; it never
returns a partial total. These budgets bound materialized live resources, not
rows examined: retained tombstones can require broad index or table scans.
Deployments must choose budgets and retention appropriate to their connection
size and keep request timeouts bounded. Larger server-side query profiles and
authoritative native extension mappings require their own explicit owning contracts.

## Verification

Use task-owned Go caches and a disposable loopback PostgreSQL cluster. Ordinary
unit/race/vet checks cover the public/codec boundaries; integration-tagged tests
require `TEST_DATABASE_URL` selecting a disposable loopback control database,
which CI's PostgreSQL service supplies, and create/drop only their own
isolated databases. They exercise
discovery, complete Users CRUD/query semantics, retained success and terminal
409/412 replay, real atomic owners, authority withdrawal, concurrent ETag writers,
scoped credentials and genuine dropped reservation/domain COMMIT acknowledgements.
No-op tests assert unchanged core/projection versions and ETag/time together with
actual audit/outbox persistence; a concurrent canonical DELETE must still finish.
The populated forward migration test holds an actual reader lock, observes the
configured timeout, then verifies preserved data after successful installation.
Username regressions exercise the public maximum input,
the selected 64/128/128/64-byte scope, full-key persistence, casefold races and
exact-key discrimination inside a
synthetically shared digest bucket; the latter is not a claim to construct a
cryptographic SHA-256 collision. Separate raw-schema fixture inserts prove that
four 128-byte scope components and the full username fit the new index; they
do not demonstrate public provisioning at that unsupported scope. Fixtures are
not native organization/SSO provisioning.
