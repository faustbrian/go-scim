# Changelog

## Unreleased

- A directory source observation's read start and deadline are truncated to
  microseconds, the precision PostgreSQL stores. On a platform whose wall
  clock has nanoseconds, such as Linux, a consumer that persisted the
  deadline and later compared it with Equal refused its own source pass.

- Pin go-identity/postgres at 7ed1c23b, which adds
  `Coordinator.TerminalReplayError`. No behaviour change here.

- Add `DirectoryGroupAbsentInactiveUserWithdrawalField` and
  `DirectoryGroupRoleAbsentInactiveUserWithdrawalField`. They let the ordinary
  and role fences admit the removal of a Group contribution whose edge is
  absent only while the User is explicitly inactive or a retained tombstone,
  so a caller can withdraw the grant of a User the source both deactivated and
  removed from the Group, and the withdrawal is refused if the User is
  reactivated or re-added before commit. A command may select only one
  inactive-User selector.

- Add `DirectoryGroupInactiveUserWithdrawalField` and
  `DirectoryGroupRoleInactiveUserWithdrawalField`. They let the ordinary
  (`RequireDirectoryGroupEdge`/`AtCommit`) and role (`LockDirectoryGroupRole`/
  `RequireDirectoryGroupRoleAtCommit`) fences admit the removal of a Group
  contribution while the Group still lists a User that is explicitly inactive
  or a retained tombstone. Previously no fence admitted that removal, so such a
  User kept the team grant or role.

- Select one mapped Group source add/repair through a distinct protected
  original and the existing registered SSO child. Reject an in-sync source,
  retain exact generation/batch/checkpoint through unknown recovery and preserve
  local/different-source grants, User continuation and Group withdrawals.

- Select one exact mapped Group source withdrawal through the existing keyed
  parent preparation and injected SSO generation-bound contributor. Preserve
  the original generation/batch/child/checkpoint and recover unknown outcomes
  through the real service-account child without changing local or other-source
  grants. Keep ordinary dry-run, User continuation and Group add/update separate.

- Continue the explicitly selected limit-one User source-withdrawal Apply
  profile through committed User cursors. Retain the original page boundary
  in the existing protected candidate so an unknown next-page commit recovers
  the same parent and child without repeating effects or changing local and
  other-source grants. Keep Group Apply and unsupported User states closed.

- Select one explicitly mapped Group/member-to-team dry-run observation through
  the existing cookie command and organization Work owners. Preserve original
  retry/cursor mapping, default User behavior and independent local grants;
  keep Group Apply closed. Inactive source Users remain conflicts even when
  their Group edge is absent or tombstoned.

- Select atomic User-containing create-only Bulk components through
  `BulkService.WithUserCreateCycles()`. Configured reference-valued User
  extensions and mutually referencing Groups retain original command
  and rollback semantics; unselected profiles continue to reject them.

- Adapt the root `ConnectionService` to the existing native connection owners
  with request-bound administrator authentication and separately selected
  cookie reconciliation. Preserve original command, retry and reveal-once
  semantics without adding storage or a new HTTP endpoint.

- Select fixed title/userType and address-aware Bulk with
  `BulkService.WithUserEmployment()`. Fresh requests retain Schema5 in the
  existing preparation owner; original Schema1/2/3/4 execution and results stay
  unchanged. Unselected readers fail closed without a new storage migration.

- Add `BulkService.WithUserAddresses()` for fresh address-aware Bulk using
  authenticated Schema4 preparation in the existing request-key owner. Retain
  exact Schema1/2/3 plans, execution, bounds and results; unselected readers
  reject the new schema. No storage migration or additional journal is added.

- Keep native Bulk User children on the original core schema when ordinary
  User addresses are selected. Preserve original Schema-1/2/3 planning, bounds
  and typed results; new address Bulk data remains explicitly unselected.

- Preserve the configured User extension descriptors during native Bulk PATCH
  preflight and reference resolution, including explicitly selected managed
  PATCH. Group and unconfigured extension paths remain denied; original
  connection, child result, retry and failOnErrors custody remain unchanged.
  Existing authenticated preparations retain their exact legacy planner,
  error-only response bound and typed denial instead of gaining new effects.

- Select explicit User extension schemas in native configuration. Keep their
  immutable descriptors with the original connection profile and preserve
  extension data through native provisioning, discovery, queries and PATCH
  without adding authoritative identity mappings. Core-only profiles retain
  their existing configuration identity.

- Prepare one original managed connection membership withdrawal with the native
  browser session, stored synchronizer and retry key. Retire only the selected
  inactive or deleted User's exact source contribution through its own native
  command, without changing the identity, SCIM projection or other-source grants.
  Recover the same parent and child after a lost commit reply using retained
  native receipts and the exact organization successor; preparation alone never
  reports a completed withdrawal. Existing dry-run and public selection remain
  unchanged.

- Explicitly select that one-withdrawal Apply profile with
  `NewManagedConnectionCookieMembershipWithdrawalReconciler`. The existing
  constructor remains dry-run only. Public Go results acknowledge only the real
  committed child; unsupported selectors and unknown outcomes never report a
  completed removal. No HTTP route or general Apply capability is advertised.

- Execute cyclic Group Bulk components that depend on an earlier
  operation again. Since managed Bulk execution began running the cycle
  with a copy of the admitted parent, the dependency checkpoint found no
  probe on the registered parent. Such a cycle never ran, even after its
  predecessor succeeded, and was never blocked, skipped or failed either:
  `ExecuteChild` and `ExecuteBulk` both returned 409. A dependency
  probe the checkpoint never consults now fails closed with 503.

- Restore original directory source authority after an authenticated prefix
  of committed SSO child effects without renewing the deadline or reopening
  unrelated inventory.

- Fence the retained first User inventory epoch inside selected SSO
  Start Work, including at final commit. Keep ordinary Start unchanged.

- Read the epoch and original deadline from an authenticated first-page
  User selector without querying current inventory or renewing authority.

- Prepare first-page User custody specifically for SSO Advance. Preserve
  the initial selector's source, epoch and expiry without making it a
  continuation or committed-child recovery cursor.

- Seal native first-page User inventory custody before reading resources.
  A restart reads the first page at the original epoch and deadline without
  renewing authority or reusing continuation or terminal custody.

- Restore the exact original SCIM source observation for selected SSO child
  work without renewing its deadline or widening its inventory epoch.

- Return original-bound targeted reads for the first Groups page selected
  from exhausted User custody, including pages without a continuation.
  Keep the original deadline, scope, and inventory epoch.

- Restore opaque SCIM User, Group, or terminal custody for an SSO source
  page Advance after restart without renewing its deadline or reading
  custody keys inside borrowed Work.

- Fence exact SSO page Advance Work with the original native source and
  inventory epoch at Apply and commit. Existing Finish fences remain
  restricted to the Finish command.

- Continue original sealed User and Group pages or User terminal custody
  after exact committed SSO membership and team-role effects. Preserve
  source scope, inventory epoch, keyset and original expiry.

- Select the configured directory-source service actor for an exact SCIM scope
  without observing authority, opening custody or renewing source expiry.

- Prepare opaque source-pass finish custody from an original sealed terminal
  before Work. Derive both exact command commitments without exposing the
  observation, and reuse native epoch fences without provider IO under locks.

- Continue an exhausted native User inventory into Groups using sealed
  terminal custody. Preserve original source authority, epoch, and expiry.
- Let the registered generation-scoped SSO finish contributor fence the
  original SCIM source epoch inside its existing Work, including before commit.

- Fence the explicitly selected active-only ordinary Group withdrawal through
  Apply and final commit without changing unselected or role removal.

- Preview managed SCIM connection drift using the original browser session and
  retry key. Retain the protected dry-run result without applying repairs.

- Opt into named managed token revocation with a native browser cookie and
  stored synchronizer. Keep fresh credential-policy and original-session Work
  fences, exact no-secret retries, sibling authority and existing bearer calls
  unchanged; never issue a replacement credential.

- Validate configured User inventory budgets without IO or source authority,
  including before an empty or over-budget preview skips native reads.

- Read only explicitly selected native User resource IDs for a bounded Group
  preview under its original source and epoch. Preserve requested order and
  native state/identity metadata without charging unrelated retained Users;
  keep missing IDs unproven and fail closed without prefixes on overflow or
  drift. Whole-inventory reads remain unchanged.

- Let a restored Group preview read bounded attribution under its exact
  original source and epoch without exporting write-capable observation.

- Seal bounded native Group inventory continuations for server-side custody
  across processes. Retain the original source scope, epoch and deadline under
  a purpose distinct from User cursors.

- Seal a native User-page cursor for server-side retention and restore it
  after a process restart. Preserve the original authority, epoch, keyset
  and deadline; continuation still requires current native checks.

- Read bounded native Group inventory pages with an opaque typed
  continuation. Retain direct member references and explicit tombstones
  without expanding nested Groups. Changed authority or epoch returns no
  page or successor. Existing complete snapshot reads remain unchanged.

- Read bounded native User inventory pages with an opaque typed continuation.
  Preserve the original authority, deadline, source epoch and resource-ID
  order. Changed authority or epoch returns no page or successor. Existing
  complete snapshot reads remain unchanged.

- Opt into a connection-local SCIM source epoch for reconciliation. Native
  User and Group projection changes advance it in the same transaction;
  rollback and exact replay leave it unchanged. Read it only with the
  original bounded source observation. This does not select paging or repair.

- Discover bounded, complete configured-source Groups under the original source
  observation, preserving native IDs, generations, commands, live ETags and
  explicit retained deletion revisions. Return only validated direct User/Group
  references without nested expansion or local identity inference; enforce raw
  byte and resource budgets without prefixes and recheck unchanged authority.
  Redact inventory formatting and reject accidental JSON serialization.

- Discover one bounded, complete configured-source User inventory under the
  original source observation. Preserve exact resource and local identities,
  explicit state, retained deletion revisions, generations and command IDs;
  deny stale authority and return no prefix on count, byte or read failures.

- Add a native standalone PATCH provenance cutover source for primaries that
  already retain password-change or signup input disposition. Preserve the
  original migration identity and behavior for existing installations.

- Opt into settling a managed connection deletion after independently signed
  approvals and native material checks pass under its current clear hold.
  The terminal state, audit and event commit together. Exact retries recover
  the retained result without changing original admission or repeating effects.

- Record one signed local SCIM material acknowledgement after the exact
  admitted deletion has discharged its native and standalone input custody.
  Recheck custody and the clear hold in the same Work. Original replay returns
  the retained acknowledgement without settling the deletion.

- Observe whether a pending managed connection has discharged retained
  material in one bounded primary snapshot, without settling the deletion.

- Add an opt-in managed PATCH provenance cutover. Once all writers are upgraded,
  require provenance on new retained input without rewriting historical
  custody or changing exact original replay.

- Opt into disposing a known standalone PATCH input after its original
  command durably aborts with the native precondition result. The protected
  retirement keeps the original claim and receipt and changes no directory
  state. Pending requests, other aborts and unknown provenance remain unresolved.

- Page known retained standalone PATCH preparations for an exact managed
  connection retirement and current clear hold. Return only original command
  identities with a binary-order cursor. An empty page does not establish
  that legacy custody is absent or that a connection can settle.

- Install an optional PostgreSQL guard that retains new managed standalone
  PATCH input only for the current active connection profile. The check and
  row lock share the preparation transaction; exact original-key replay and
  earlier retained input stay unchanged.

- Opt into disposing a genuine unstarted standalone managed User PATCH
  through the existing authorized connection retirement worker. Authenticate
  the retained input and permanently retire its exact command ID with the
  erasure, without creating an original journal. Existing claims and unknown
  legacy provenance remain outside this path.

- Opt into retaining standalone managed User PATCH preparation provenance
  after installing the Identity PostgreSQL history. Authorized retirement
  cleanup authenticates the original preparation after rotation, retaining
  the exact command and unrelated custody. Unknown legacy profiles are not
  inferred from new provenance.

- Prepare native terminal connection-deletion custody without changing the
  original pending admission. Build two unique indexes concurrently, then
  validate both before permitting one terminal record. This migration adds
  no settlement service or state change.

- Independently opt into acyclic managed User PATCH in native Bulk with a typed
  PATCH/PUT selection. Complete canonical PATCH intent, strong child version,
  source withdrawal and checkpoint retain their original admitted Work; restart
  follows only the authenticated committed Organization successor. Preserve
  already-inactive PATCH semantics, independent membership, original deadlines,
  prior request identities and the existing operation selections.

- Opt into acyclic managed User PUT in Bulk. Explicit inactive replacements
  retire the exact directory membership source in the child Work and retain
  the committed organization successor for ordered restart. Prior Bulk
  selections and their original request identities are unchanged.

- Withdraw the exact directory membership source when standalone managed User
  Replace explicitly makes its projection inactive. Keep unrelated membership,
  omitted-activity replacement and original receipt replay unchanged.

- Select managed acyclic User POST and DELETE independently alongside Groups.
  User POST uses the existing managed identity and projection owners and does
  not grant organization membership. Group-only and DELETE-only exact retries
  keep their original identities when User POST is enabled.

- Opt into managed Bulk Groups and acyclic User DELETE with an issued bearer.
  The User tombstone and exact directory-source withdrawal share the original
  checkpoint transaction. A restarted graph follows only its committed
  Organization version succession within the original admission deadline.

- Allow a separately authorized administrator to dispose the encrypted
  preparation of one exact terminal managed User PATCH after verified
  connection retirement. Keep the original correlation and effects.

- Run native Group Bulk with an issued managed connection bearer and explicit
  admission. User children are not selected; a retired bearer cannot execute
  or replay Group Bulk results.

- Remove only encrypted preparations from terminal Bulk graphs for an exact
  retired source, preserving graph results and command custody. Use separate
  retention authorization and durable hold-bound batch progress.

- Clear current User and Group external IDs for a retired SCIM source with a
  separate retention grant and bounded, replayable pages. Preserve local
  records, other resource fields, and historical request custody.

- Remove retired SCIM provisioning mappings through an explicit, separately
  authorized retention command. Keep pending management reads, ordinary
  provisioning validation and original deletion replay intact.

- Allow a separately authorized retention command to remove only the revoked
  SCIM bearer verifier after a current clear hold and exact cleanup checkpoints.
  Preserve the disabled connection, local records and original recovery history.

- Record ordered managed SCIM deletion hold decisions under separate current
  privacy-administrator authority. Keep the original deletion admission and
  retained data unchanged.

- Record one signed SCIM organization-bridge preservation acknowledgement
  after accepted SSO retirement and exhausted scoped Bulk work. Keep local
  identities, memberships, teams, roles and attribution unchanged, and leave
  the deletion cascade pending for the remaining consumers and finalization.

- Retain one original signed SSO retirement acknowledgement for an exact pending
  managed deletion, using dedicated retained verifier keys and current SCIM
  administrator authority. Exact replay preserves proof bytes without completing
  another consumer or closing the deletion cascade.

- Observe one exact pending managed deletion for trusted SSO directory-work
  status without row locks or provisioning authority. Retain the original
  manifest, generation, aggregate-version and trigger fences; fail closed
  without acknowledging or closing deletion.

- Let the native SSO Group worker select a live managed SCIM source without
  a provisioning bearer or Group/Bulk protocol execution.

- Require the exact pending SCIM deletion in an authorized SSO cleanup
  transaction without restoring provisioning authority.

- Apply and replay one signed audit acknowledgement for an exact pending
  managed connection deletion. Require the original retained audit; keep
  the connection denied without completing the cascade.

- Select an exact managed connection as a trusted, bearer-free SSO Start
  source. Fresh proof requires the current live owner; a reconstructed
  selector can still participate in exact historical SSO replay.

- Recover an expired original Group-create Bulk command and settle its
  deletion blocker together, only when all original owners prove noncommit.

- Settle a ready Bulk child with a proven original dependency-failure
  rollback, without rewriting its original receipt or audit.

- Let an exact SSO directory-sync Start fence the original configured
  SCIM source during Apply and commit. Do not lend provisioning authority or
  change the existing child command contracts.

- Settle one eligible unstarted Bulk child during pending connection
  deletion. The separate cleanup command retains an exact failed result,
  releases its blocker and cannot settle claimed or uncertain child work.

- Run one native Bulk cleanup checkpoint attempt as a fresh SCIM
  administrator. Exact keyed retries recover the original result; an
  unfinished child still prevents that scan from advancing over it.

- Checkpoint a pending deletion's retained Bulk scan in the original Identity
  command transaction. Resume from the last terminal prefix without skipping
  incomplete parents, acknowledging cleanup, or erasing data.

- Observe retained Bulk work for one exact pending deletion generation using
  a bounded parent-key page and a concurrently installed scope index. The
  observation neither advances the cascade nor authorizes erasure.

- Opt into managed connection deletion with a current cookie session and the
  named stored synchronizer. Fence the original session in the same Work and
  preserve the original pending result without permitting bearer recovery.

- Admit exact managed connection deletion with fresh administrator authority.
  Deny the bearer atomically with the original pending cascade and required
  audit and event, without removing directory or organization records.
  Keep pending targets unresolved in provider retirement inventory.

- Add forward-only managed connection deletion admission storage and a distinct
  pending connection state. Installing the history changes no existing record
  and does not enable a deletion executor.

- Expose authorized Bulk-only capability discovery and the same effective page
  limit used by the native executor.

- Admit independent managed no-Bulk ServiceProviderConfig through the existing
  scoped bearer, both resource policies and final native authority fence.

- Admit the managed Schema and ResourceType catalog with both resource policies
  and current native authority before disclosure, without querying resource
  payloads or changing directory state.

- Opt into managed mixed root Search with dual native policy, one admission and
  one bounded PostgreSQL snapshot across Users and Groups.

- Add explicit GroupSearch-only admission for an actual issued current managed
  bearer and exact tenant, with the existing trusted member ceiling and private
  configured client. Validate SearchRequest/Group query/current authority before
  one gate and the scoped native snapshot; preserve original fences without new
  SQL, migrations or changes to ordinary provisioning or admitted Group Get/List.

- Add UserSearch-only managed admission with the actual issued bearer, exact
  tenant and private configured client. Run one quota gate after existing
  SearchRequest/current-authority validation and before the scoped primary
  snapshot; preserve query, deadline, denial and disclosure semantics without
  new SQL or changes to ordinary provisioning or admitted Get/List.

- Add opt-in `ManagedConnectionCookieRotator` with current native cookie and
  stored synchronizer admission before server-owned preparation, execution and
  recovery. Fence the frozen original session in Apply/final Work; keep the
  existing canonical selector and bearer bytes while separating cookie intent.
  Exact retries and uncertain commits never reveal another credential.

- Add opt-in `ManagedConnectionCookieUpdater` for mapping updates with native
  cookie-mode synchronizer admission, a pre-quota actor check, original-Work
  Apply/final session fences and transport-distinct keyed intent. Existing
  bearer APIs, original input serialization and provisioning custody remain
  unchanged; no new storage or migration is introduced.

- Add keyed managed `ConnectionUpdate` with fresh exact `org:scim-write`
  authority, explicit scope/version and optional displayName mapping changes.
  Preserve existing bearer custody and directory data; atomically advance the
  actual provisioning profile, protected audit and lifecycle version, and
  recover only the original redacted successor after uncertain commits.

- Revoke one exact managed bearer through original server-command custody,
  fresh `org:scim-credentials` authority and the existing native Work. Compare
  token and connection version, preserve directory data and siblings, and
  recover only the original no-secret result after an uncertain commit.
- Add `TokenID()` to original create/rotate results without changing their
  field layouts; metadata-only recovery retains no bearer or token locator.

- Check the retained managed SCIM policy for a separate provider-deletion
  command that retires one non-final membership source.

- Read the exact retained managed SCIM connection and User versions needed
  to prepare a provider-deletion membership removal.

- Verify the retained managed SCIM remove-membership policy for an exact
  revoked connection and User inside SSO provider-deletion Work.

- Retain ordered SCIM provider-deletion progress across restarts. Advance only
  past confirmed retired connections and recover the original batch by command.

- Optionally fence new SCIM connection inserts for a deleted enterprise
  provider at the shared PostgreSQL boundary. Cover older configured and
  managed writers without changing existing connections.

- Accept the exact connection as the retirement event subject while retaining
  the original cascade binding and compatibility with cascade-bound commands.

- Page one deleted provider's SCIM connections by the existing primary key.
  Distinguish active managed, active configured, and retained retired rows.

- Opt managed SSO provisioning and credential issuance into immediate denial
  from the exact provider tombstone before connection retirement.

- Retire an exact provider-managed connection in borrowed SSO deletion Work.
  Revoke its bearer without removing directory data or original history.

- Apply the persisted RemoveMembership policy when a managed User Patch makes
  its projection inactive. Retire only the exact current source atomically;
  retain the ordinary response, original replay and independent grants.

- Add explicit admitted conditional Group Delete for issued managed bearers and
  the exact tenant. Retain the existing canonical headerless and optional-alias
  empty 204 replay, atomic tombstone, audit and outbox without changing member
  resources or organization membership. No SQL, migrations, replay owner or
  other operation selection is added.

- Add explicit admitted conditional Group Patch for issued managed bearers and
  the exact tenant. Preserve ordered typed member updates, native CAS, exact
  no-op metadata and denial audits; retain original headerless replay in a
  separate Group Patch domain without new SQL, migrations or replay ownership.
  User/Bulk, Group Replace and ordinary Group behavior remain unchanged.

- Add explicit admitted conditional Group Replace for issued managed bearers and
  the exact tenant. Preserve complete replacement, typed member isolation and
  native atomic CAS; retain one original headerless replay in a separate Group
  Replace domain without new SQL, migrations or replay ownership. User/Bulk and
  ordinary Group request-key behavior remain unchanged.

- Add explicit admitted Group Create for issued managed bearers and the exact
  tenant, using the configured native client and existing Group store. Retain
  bounded typed member isolation, native request keys and original replay;
  no SQL, migration, retry owner, HTTP route or other write selection is added.

- Add explicit admitted Group Get/List for issued managed bearers and the exact
  tenant, using the configured native client, existing Group store and trusted
  member ceiling. Preserve root query/version semantics, original deadlines,
  redacted denials and disclosure fences; no new SQL, rate owner or HTTP route.

- Add explicit admitted conditional User Replace for issued managed bearers.
  Preserve full omission/replacement semantics, one original command and exact
  headerless retry in a separate private Replace namespace; retain the published
  PATCH namespace, ordinary provisioning, configured/Bulk behavior and SQL.

- Add explicit admitted conditional User Patch for issued managed bearers.
  Bind the canonical scoped request to one original command and retain its
  resource and ETag on headerless retry without applying another update.

- Add explicit admitted conditional User Delete for an issued managed bearer
  and exact configured native client. Preserve existing If-Match checks,
  membership-source withdrawal and canonical headerless 204 replay, without
  changing ordinary provisioning, SQL, migrations or caller-key behavior.

- Add explicit admitted User Create for an issued managed bearer and exact
  configured native client. Validate and authorize before charging the gate,
  then retain original native writes/replay, deadlines and redacted denials.
  Ordinary provisioning, admitted reads, SQL and HTTP routing are unchanged.

- Rotate managed connection bearers through an exact server-prepared command
  with current administrator authority and zero predecessor overlap. Commit
  the successor digest, version, protected audit and outbox together; recover
  original metadata without revealing bearer material again.

- Add explicit admitted User Get/List for an issued managed connection bearer.
  Bind the selected native service-account client and tenant after current
  authentication and authorization, using the root protocol's synchronous gate,
  original deadlines, redacted denials and final disclosure fence. Ordinary
  managed provisioning, SQL and HTTP routing are unchanged.

- Create and read managed SCIM connections with current administrator authority.
  Reveal the issued bearer once for scoped User provisioning. Conditional
  managed Delete atomically tombstones the User projection and withdraws only
  the exact organization membership contribution.

- Read ordered SCIM User source states for directory reconciliation, retaining
  exact native revisions and distinguishing unknown mappings from deletions.

- Bind Bulk execution and discovery to the same native executor and an
  authenticated, once-per-attempt transport admission decision.

- Retain unsupported Bulk methods without a resource operation or Location.
  Preserve symbolic dependencies, cutoff, and replay.

- Retain pre-write Bulk validation errors found after Prepare against the
  original snapshot, including PATCH `noTarget`, `mutability`, and replay.

- Retain malformed User/Group creates and planner-invalid PATCH paths as
  typed child results in opt-in Bulk. Preserve dependency and cutoff order.

- Add an opt-in Bulk profile that retains exact resource validation results
  emitted before Prepare, with audited cutoff and identical replay.

- Wait for the admitted target of a symbolic User or Group mutation with
  structural `invalidValue`. Retain dependency failures or audited cutoff
  skips before structural denial, and authorize the resolved Location.

- Retain structural `400 invalidValue` denials for literal User and Group
  mutations. The declared resource permission is required to settle or
  disclose the audited result and its Location.

- Retain a malformed Bulk child with no resource target as an audited
  `400 invalidValue`. Apply cutoff or continue without a resource write.

- Retain a Group-create `invalidValue` reported before writes as a protected
  Bulk child denial. Count it toward cutoff and replay the exact result.

- Drive the admitted mixed Bulk graph in one bounded native call. Preserve
  original component order, independent commits, and exact terminal replay;
  return no Bulk response on an incomplete or unknown outcome.

- Execute conditional User PUT, PATCH, and DELETE in opt-in native Bulk.
  Retain original result versions and confirmed failures on replay, and let
  User DELETE remove only the connection-scoped SCIM projection.

- Add opt-in native mixed Bulk for acyclic User creates and supported Group
  operations, with typed forward references and replay from original commands.
- Settle a started acyclic child as a retained 503 after the kernel confirms
  rollback, without reexecuting the aborted command or counting an unknown.

- Settle external predecessors of all-Group Bulk create cycles as a whole.
  Resume after success, retain an audited skip for each member at cutoff, or
  record each original dependency failure without applying any Group.

- Retain acyclic Group Bulk dependency blocks and definitive 424 results. Resume
  after predecessor success, or retain an audited skip if cutoff is already active.

- Execute an all-Group create cycle atomically through an original child.
  Replays retain all original successes or all protected dependency failures,
  including audited skips once the parent reaches its error threshold.

- Use the ordinary Group writer for acyclic Bulk replace, PATCH and delete.
  Retain encrypted original preparation, operation-specific replay, and the
  exact protected 404, 412 and 428 results. Install the additive Group Bulk
  mutation migration before selecting these operations.

- On an authorized Group Bulk retry, reconcile a previously recorded native
  denial that predates child failure accounting. Count it once and emit a
  separate reconciliation audit without changing the original denial.

- Read the terminal response for an admitted Group Bulk request without
  admitting another request, attaching a retry key, or executing a child.
  Replay preserves declaration order and omits unprocessed cutoff skips.

- Retain definitive native Group Bulk child denials without applying the Group.
  At the configured error threshold, skip remaining admitted children and
  append one protected audit per skip in the same transaction. Ambiguous
  outcomes remain retryable; Bulk HTTP and discovery stay disabled.

- Record protected `identity.scim.bulk_admit` events for newly prepared Group
  Bulk admissions. Existing preparations and requests retain their original
  event and retry behavior without re-emitting it.

- Execute and recover an admitted acyclic Group create using its original
  authorization and IDs. Commit its ordinary Group projection and typed
  result checkpoint together. Routing and discovery remain unchanged.

- Add explicit native Group Bulk admission. Prove the response ceiling before
  retaining one parent and every ordered child and dependency together. Exact
  retries recover the original admission. This does not execute children or
  enable Bulk in HTTP or discovery.

- Carry the exact original role transition across a sealed directory batch
  and reject recovered prefixes that do not match the current sealed owner.

- Carry the exact organization version committed by a directory User child
  into the next sealed source observation without renewing any original
  evidence or bypassing the next child's authorization fences.

- Expose bounded exact Group edge states for drift inspection. Distinguish
  proven absence, an inactive User and an unproven link while preserving the
  existing boolean role-eligibility API.

- Read exact current Group role edges in an ordered bounded primary batch
  and compose role-bearing Work with its own organization successor.
  Existing Group and User reconciliation remains unchanged.

- Fence SCIM User admission and withdrawal in the same transaction as the
  organization effect. Final source checks accept only that command's own
  organization successor and retain the original authority deadline.

- Fence the exact revision of an inactive or deleted SCIM User in the
  original SSO deprovisioning child's Work. A different identity, source
  revision, or later reactivation cannot authorize withdrawal.

- Fence the exact SCIM Group/User edge during the original SSO child write
  and final commit. Require the scoped User projection to identify the
  target. Withdrawal can use retained tombstones; unknown Groups and
  inferred or nested membership cannot authorize a change.

- Bind configured SCIM source evidence to the exact original SSO child
  command. Recheck the same organization, connection and expiry in native
  Work before changes and at final commit; no synchronization authority is
  inferred from a valid connection.

- Add an explicitly selected native Groups profile with authenticated discovery,
  complete CRUD/filter/search/pagination, atomic typed same-connection member
  validation, ETag/no-op/CAS and retained original retries through the existing
  kernel journal. Install the additive Groups migration before activation.
  Existing Users selection stays unchanged; Groups are projections/references,
  not authoritative teams, roles, identity creation or organization reconciliation.
- Add authorized native discovery and complete scoped Users CRUD, filtering,
  search and pagination over the existing protocol and PostgreSQL owners.
  Install the forward Users metadata migration and the kernel status/canonical
  request histories before activation. Updates use actual kernel attribute CAS;
  no-op PATCH preserves versions/time, and canonical DELETE retains its original
  empty response without deleting the global user. Core names/emails/active
  remain SCIM projection data, not verified identifiers or global deprovisioning.
- Preserve original uniqueness and ETag failures on exact retries, including
  after later resource changes or deletion, through the existing kernel journal.

- Complete the Linux/amd64 native dependency manifest and verified checksums
  without changing selected dependency versions.
- Preserve complete admitted usernames without PostgreSQL B-tree size failures;
  checked digest lookups retain exact canonical equality, with creates serialized
  through their existing connection row.
- Reject configured tenant and connection IDs outside the existing 1..64-byte
  ASCII letter/digit/underscore/hyphen audit profile before bootstrap; organization
  and provider IDs remain bounded to 128 bytes and admitted usernames to 4096 bytes.
- Add the optional native configured-connection SCIM active UserCreate/UserGet
  profile, using existing kernel, organization, authorization, audit and outbox
  owners for atomic provisioning and retained keyed command outcomes.
- Require explicit forward schema installation and trusted configured bootstrap;
  no existing connection rotation/reactivation, broader SCIM lifecycle, group,
  organization-membership, synchronization or HTTP profile is enabled.
