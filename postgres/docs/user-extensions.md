# Native User extension profile

Select User extension descriptors explicitly in `scimpostgres.Config.Extensions`
before calling `NewService`. The same schema is used for discovery, writable
input, PATCH, filtering, sorting and response projection. An empty selection
keeps the existing core-only profile.

For example, after preparing the normal native configuration, pool and keyring:

```go
config.Extensions = []scim.Schema{{
    ID: "urn:example:scim:schemas:extension:personnel:2.0:User",
    Name: "PersonnelUser",
    Attributes: []scim.Attribute{{
        Name: "employeeNumber", Type: "string", CaseExact: true,
        Mutability: "readWrite", Returned: "default", Uniqueness: "none",
    }},
}}
service, err := scimpostgres.NewService(pool, config, keys)
if err != nil {
    return err
}
if _, err := service.InitializeConfiguredConnection(ctx); err != nil {
    return err
}
```

Create a User with both schema URNs and the extension object:

```json
{
  "schemas": [
    "urn:ietf:params:scim:schemas:core:2.0:User",
    "urn:example:scim:schemas:extension:personnel:2.0:User"
  ],
  "userName": "PersonnelPerson",
  "urn:example:scim:schemas:extension:personnel:2.0:User": {
    "employeeNumber": "Emp-42"
  }
}
```

Call `service.Execute` with `scim.UserCreate`, the configured bearer and
`application/scim+json`. Retain the returned resource ID and ETag. Read with
`scim.UserGet`, and use the exact ETag as `IfMatch` for `scim.UserPatch`.
The extension path is
`urn:example:scim:schemas:extension:personnel:2.0:User:employeeNumber`.
For example, filtering that path with `eq "Emp-42"` matches the value above;
`eq "emp-42"` does not because this descriptor is case-exact.

Construction deeply snapshots the descriptors. Mutating the original slices
does not change the service. The entire extension selection belongs to the
connection's configuration identity: adding, removing or changing it cannot
re-bootstrap or authenticate an existing connection under a different profile.
Retain the original configuration for its retries. No schema migration is
needed: extension values use the existing bounded SCIM projection and atomic
native command, audit and outbox transaction.

For managed connections, put the same selection in
`ManagedConnectionWriteConfig.Provisioning.Extensions` before constructing the
managed service. Its template is also deeply copied. Issued User provisioning
and combined User/Group discovery and root search retain those User descriptors;
this does not select Group extensions or additional native attribute mappings.

When native User Bulk mutations are explicitly selected, Bulk PATCH preflight
and reference resolution use those same immutable User descriptors. A managed
connection must additionally select `ManagedBulkUserMutations{Patch: true}` on
its existing Bulk owner. Pass the original ETag in the child `version` and
retain the original request/key for retries. Unknown schemas and User extension
paths on Group children remain `invalidPath` results; they still participate
in the existing `failOnErrors` cutoff. This does not enable Bulk or PATCH by
itself, add a route, or select Group extensions.

An original Bulk preparation admitted before extension-aware planning retains
its legacy nil-descriptor graph and error-only response bound. Repeating that
request/key does not turn its former `invalidPath` child into a mutation or
replace a terminal denial. New preparations explicitly bind resource-scoped
planning in their existing authenticated schema-3 custody; pre-upgrade readers
reject that unknown schema rather than reinterpret it. Schema-1/2 preparations
retain their original audit meaning. When current selected planning rejects a
reference or response bound, only an exact authenticated legacy preparation may
recover through the existing read-only custody lookup. It never allocates a
fresh parent or aliases a rejected request. Unknown/current planner fallback
and generic recovery failures stay closed. Retain the exact original profile,
request and keys for recovery, and upgrade readers before using new planning.

Extension values are not mapped identity attributes, verified identifiers,
organization memberships or credentials. Existing authorization, scope,
deadline, stored-resource and bounded-snapshot limits still apply. The selected
example does not claim the complete RFC enterprise schema or interoperability
with an external directory.

The integration-tagged `TestNativeUserExtensionConsumer` exercises this public
path against real PostgreSQL, including denial without a response body.
