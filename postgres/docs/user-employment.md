# Native User employment descriptors

The ordinary configured/managed User service accepts `title` and `userType`
through its existing core schema. No schema migration, identity-field mapping or
new configuration is needed. The values persist in the existing connection-local
SCIM projection; they do not assign organization roles, memberships or verified
identifiers. The selected mapping still owns only its configured native fields.

Create with ordinary `schemas`, `userName`, `title` and `userType`; use the
returned resource ID and ETag for a conditional PATCH. For example:

```json
{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"title","value":"Principal Engineer"},{"op":"replace","path":"userType","value":"Employee"}]}
```

`userType eq "employee"` matches Employee case-insensitively. `sortBy: "title"`
uses ordinary stable sorting; `attributes: "title"` omits `userType`. A complete
replacement removes omitted descriptors. Custom `userType` strings are allowed.

Default and address-only Bulk profiles intentionally retain their old core
paths. They do not accept these fields or change retained preparation/replay
meanings. This ordinary profile adds no additional native attribute mapping.

A User already storing `title` or `userType` is outside those frozen Bulk
profiles, not merely a User whose current request writes the new fields.
Subsequent Bulk PUT, PATCH or DELETE may therefore fail closed even when the
request contains only previously supported fields: the stored projection must
also validate against the selected Bulk schema. Select
`BulkService.WithUserEmployment()` explicitly for fresh employment-aware Bulk.
Its fixed address-and-employment core uses sealed Schema5; retained older
requests keep their original interpretation, and unselected readers reject
Schema5. Upgrade readers before enabling it. This adds no schema migration or
managed Bulk variant.

The integration-tagged `TestNativeUserEmploymentConsumer` exercises real
PostgreSQL create/get/PATCH/retry/list/replace/delete and malformed-type and
foreign-credential denial through the public native service.
