Each preset has a `<name>.json` record. Connections select it with `"preset": "<name>"`. A preset
without `catalog.defaults` takes those of its protocol. This directory is Tinfoil's catalog; a
Perimeter ships with it. `GOWORK=off go run . catalog <directory>` in `dev/presets` prints a
directory's presets as one catalog file, and the Catalog workflow publishes this directory's to
the `catalog` release under its SHA-256, with its digest in `latest`.

A policy's `catalogs` table lists the catalog files a Perimeter uses, each as
`<SHA-256> = "<https URL>"`. They add to the presets it ships with, and a listed preset replaces
the shipped one of its name; a name belongs to one listed catalog only. A catalog at
`<SHA-256>.json` is followed: a `latest` file beside it names the newest digest, and the owner
moves to it from the Catalog tab. The shipped presets follow Tinfoil's catalog the same way, until
the policy lists one of its versions.

For authoring, see [adding protocol presets](../../../dev/presets/README.md#adding-protocol-presets).
Provider request definitions live in the JSON files; SDK scenarios and coverage
live in [tf-test's use cases](https://github.com/tinfoilsh/tf-test/tree/eaf007c2890ca041df40a2cf3bc79c23507bb8cf/services/connections-flywheel/usecases).
For local live smoke checks and service setup, see the
[manual connector tests](../../../dev/manual_tests/README.md).

## Preset format and authorization

The catalog contains setup fields, the connection's default setup under its kind,
defaults, and permission actions. Field paths are relative to the connection. A
`credential` field sets the connection's credential its key names.
Protocol definitions have their own sections:

- `http.operations` maps operation IDs to reviewed HTTP operations, including GraphQL matchers. IDs also determine candidate evaluation order; ambiguous matches are rejected.
- An operation's optional `path_patterns` maps capture names to Go regular expressions. Each expression must match the entire captured value and is checked before ambiguity detection. Unknown capture names and invalid expressions fail compilation. For example, `"path_patterns": {"release_id": "[0-9]+"}` keeps GitHub release-by-ID requests distinct from `/releases/latest`. This is a matching constraint, not a scope type conversion; extracted IDs remain strings. Literal routes do not automatically outrank parameter routes. Constraints require a Perimeter version supporting this field.
- In an operation with a JSON body, `fields` maps JSON pointers to literal values, where `null` requires the field to be absent, and the optional `present` lists pointers that must exist with any value, including `null`.
- A selector has one type. To bind a body that is either an object or an array, such as a PostgREST insert, use two operations: one with `"present": ["/0"]` and an `array` selector, the other with `"fields": {"/0": null}` and an `object` selector.
- An operation's `params` lists the other query keys it accepts. In a key, `{name}` matches any characters, so `expand[{i}]` accepts `expand[]` and `expand[0]`; unless `open_params` is set, such an operation must bind the whole query (`{"from": "query", "at": ""}`) in its grant.
- A path with an empty segment (`//`) is refused unless an operation path has one in the same place, as in `/wp/v2/templates/{theme}//{slug}`. Captures never contain one.
- `http.slots` requires requests to stay within the connection's configured API addresses.
- `http.format_suffixes` lists suffixes such as `.json` that a request's last path segment may add to an operation path's last literal segment, so `/tickets.json` matches `/tickets`. Captures keep the suffix.
- `http.trailing_slash` lets a request add or omit one trailing slash, except where an operation path ends in a `{name*}` capture, whose value keeps it.
- `http.origins` maps set names to origin templates such as `https://dynamodb.{region}.amazonaws.com`. An operation whose origin is `{name}` matches any template in the set; `{origin}` also matches the configured `policy_options.origin`. That origin can end in a base path, such as `https://example.com/rundeck`; `{origin}` operations then match only requests under it, and their paths omit it. A host label is literal or holds one capture, written like a path capture, that matches one whole label. Captures become string parameters unless the scope already selects that name; `{"from": "host", "at": "region"}` reads them. Templates in one set with the same number of labels must capture the same names in the same labels.
- Top-level `fragments` maps lowercase keys to presets with HTTP operations and no fragments of their own. Loading adds each fragment's actions under `key.` with a `key` parent titled after the fragment, less a leading provider title, unless it defines `key` itself, its operations as `key.<ID>`, its origin sets as `key` (for `origin`) or `key.<name>`, and its sensitive query names. Its setup, defaults and warning are ignored. Name collisions, resources in a fragment and operations on an origin set the fragment does not define fail loading.
- A slot origin `https://*.example.com` covers every HTTPS host under that domain on the default port; an exact slot on another connection outranks it. A base path in a slot origin prefixes the slot's `path`. A header slot's `Authorization` scheme matches in any case. A `sigv4` slot that omits `service` or `region` takes them from the client's credential scope; one that omits `secret` reads JSON AWS credentials from its value.
- A connection whose preset's one HTTP operation is a catch-all `request` taking any method and path, such as `custom_api`'s, can list `http.endpoints` as `{methods, path}` entries. Each listed method and path replaces it with a copy of that operation with that ID, such as `GET /items/{id}`, under an action of its own beneath the operation's, with any dot in it written `%2E`. Access, approvals and `match_only` then apply to them as to any listed operation; an empty list lists none.
- `http.sensitive_query` lists high-entropy bearer query values to fingerprint before capture, including unknown or invalid requests. Extracted parameters see the same fingerprints, preserving approval distinctions without retaining the credentials. Literal query-value matchers cannot use these fields.
- `mcp.scope` selects service resource identifiers from MCP tool arguments. `mcp.unscoped` lists the tools whose arguments do not say what they act on, such as searches, which name no resource.
- `mcp.token` places a pasted token like an `http.slots` entry instead of `Authorization: Bearer`: a `header` with an optional `prefix`, a `query` parameter, or the `basic` `user` or `password`. OAuth sign-ins still send `Authorization: Bearer`.
- `grant` on an HTTP operation or `mcp` names the scope fields a saved approval binds. Omitted, it binds every parameter; `[]` binds none.
- `resources` maps each kind of resource the preset's requests act on, such as `repository`, to the `names` that name one: templates such as `{owner}/{repo}`, whose parameters' values are its name; the first gives the name's shape, and a last parameter written `{path*}` takes a value that may hold `/`. A request acts on a resource for each template its operation can select: an HTTP operation whose scope selects every parameter as a string or an array, optional or not, and an MCP tool whose pinned input schema declares them all, or any tool that is not pinned. A missing value leaves the resource unnamed; an array names one for each element, and none where it is absent or empty. A kind's `parent` is the kind whose resources hold its own, such as `organization` for `repository`, with a template that starts the kind's first, as `{owner}` starts `{owner}/{repo}`, and a request that names both acts on the one held. A kind marked `ignore_case` names its resources in lowercase. A kind whose `reach` is `public` holds resources anyone may see, along with what they hold, unless the connection's `policy_options.private` patterns, written as the selectors of an access block's `resources`, match their names. A kind whose `reach` is `recipient`, such as a user, receives what a request delivers: sending or sharing to one those patterns do not match, or that the request leaves unnamed, reaches anyone.
- `catalog.env` maps environment variables to credential keys, such as `"GH_TOKEN": "GITHUB_TOKEN"`. The connection list gives each variable its credential's placeholder, and the CLI exports it.

For example:

```json
{
  "title": "Example",
  "catalog": { "actions": { "items.read": { "title": "Read items" } } },
  "http": {
    "operations": {
      "items.get": {
        "action": "items.read",
        "effects": ["read"],
        "method": "GET",
        "origin": "https://api.example.com",
        "path": "/items/{id}",
        "scope": { "id": { "from": "path", "at": "id" } }
      }
    }
  },
  "mcp": {
    "scope": { "id": { "at": "/id", "optional": true } }
  }
}
```

HTTP selectors choose a source with `from`, then a field or JSON path with `at`.
MCP selectors always read arguments, so they need only `at`, an optional `type`,
and `optional`. Missing optional values are accepted; present values must have
the declared type. The default type is `string`. Unknown configuration fields
are rejected.
An HTTP `array` selector with `split`, such as `","`, reads a list written as one string, split at those characters and at whitespace.
A Git push's body reads as `{"branches": [...]}`, the branches its commands update, or one empty name where it cannot read every command.

Each connector describes its own parsed requests in Go. HTTP and GraphQL matching
live in `connector/web`; MCP argument selection lives in `connector/mcp`.
Preset validation compiles JSON paths, orders selectors, and indexes HTTP
operations by origin, method, and path. Matching still rejects overlapping
operations. HTTP metadata selectors use the shared JSON field conversion.
The shared `facts` package defines the snapshot, owns label
observation, and supplies label ordering and the effect vocabulary. The same
effect vocabulary drives preset validation and the app's permission display.
Go lists each effect's integrity and confidentiality traits in
`data.levels.effects`, for Rego to read.
`facts.Details` has typed fields for each protocol, such as
`f.Details.HTTP.Method` and `f.Details.MCP.Arguments`. Protocol data types live in
`facts`; parsing and description methods stay in their connectors. A new protocol
adds its detail type to `facts`.

A parsed request implements `connector.Request.Describe`. It returns facts,
with non-serialized approval scope and definition dependencies, and any
validation error. It must not mutate its input or perform I/O. The Perimeter
supplies the live connector, typed policy options, and protocol preset on every
evaluation, including after
an owner approves a waiting request.

`policy.go` finalizes every description by resolving catalog effects, connection
labels, and public/private resource settings. Effects and configured labels are
validated when loaded or compiled. Connectors supply request kinds, which default
to `operation`. The Perimeter treats an empty action or one without configured
effects as unknown; preset compilation rejects explicit empty effect lists.
Action effects inherit from the nearest configured ancestor. HTTP
operations supply their own effects. Renaming a preset does not change how its
requests are described. An explicit, empty `http.operations` map leaves HTTP
requests unknown. A preset without an HTTP section uses the connector's generic
browse/submit actions when its catalog defines their effects.

Policy and audit receive independent views of the same JSON snapshot.
`Facts.Snapshot` uses standard JSON encoding and preserves exact numbers
in bodies and service-specific parameters. Common fields live at
`input.facts.operation` and `input.facts.parameters`; `input.facts.label` is the
agent's current label and `input.facts.flow` the connector's hint about the request.
`input.facts.principal.key` and `.name` identify the requesting agent and come from
the Perimeter's current identity settings. `input.facts.kind` is `operation`,
`admission`; omitted kinds from connector descriptions default to
`operation`. Admission authorization uses this field. Protocol detail
keys do not select authorization behavior.
Protocol details live at `input.facts.details.http`, `input.facts.details.mcp`,
and the corresponding names for other connectors. For example:

```rego
package sentinel

allow if input.facts.connection != "web"

allow if input.facts.details.http.host in {"api.example", "docs.example"}
```

A JSON request body of up to 8 MiB is parsed whole into
`input.facts.details.http.body`. A larger one, up to 128 MiB with a declared
`Content-Length`, holds only the members the connection's preset reads, so a
policy that reads other members should check
`input.facts.details.http.body_digest`, which then holds `sha256:<hex>` of the
whole body. A parameter that selects the whole body holds the digest instead, so
a saved approval whose `grant` binds it covers only that body. Presets
with GraphQL operations, Tinfoil connections and WebSocket messages parse at
most 8 MiB; other bodies over 8 MiB are `opaque`.

Owner policies remain in `config.policies`. They allow requests and can require
approval using both common and protocol-specific facts. They do not supply
operation descriptions.
Unknown requests have a null operation and require approval; malformed or
ambiguous matches are refused. Admissions have a null operation too and are told
apart by `input.facts.kind`. Approval grants stay
outside the facts snapshot. Records contain `facts`, `decision`, `scope`, and, when
refused, `refusal`; the app reads operation, title, parameters, principal,
connection, and the current label from `facts`. Audit records add lifecycle fields
without duplicating those facts.

Go resolves the policy's access into `input.authorization.modes`, one
`{mode, from}` entry per effect of the request. `off` denies the request;
`ask` adds the requirement `effect.<effect>`.

The Rego rules in `cmd/perimeter/config/lib.rego` apply those modes, the label-flow checks, and
saved approval waivers. Every request evaluates the same prepared query,
`data.perimeter.decision`. Owner policies receive `input.facts` and
`input.authorization`; they can also read `data.perimeter.gaps` to inspect remaining
approval requirements. Lattice settings are available in `data.lattices`, and
label levels in `data.levels`. Description errors are appended to denials in Go.
Owner policies cannot define
rules or data under `perimeter`, `lattices`, or `levels`, which the Perimeter reserves.

The decision has one `outcome`, `allow`, `ask` or `deny`, with `sends` and the
outcome's own field: `next` for allow, `gaps` for ask, or `reasons` for deny;
any deny reason wins over any gap. `allow` needs every built-in check to
pass and `data.sentinel.allow` to be `true`, so a Perimeter with no policy in
package `sentinel` refuses every request, as does an evaluation error. Onboarding
writes that policy. `allow` rules add up across owner policies, so a second
policy can only widen what the first allows. A Perimeter started with
`-base-policy` also needs `data.perimeter.base.allow` to be `true`.

`data.sentinel.approvals` adds approval requirements. For example:

```rego
package sentinel

approvals contains {"id": "owner.payment_limit", "message": "Payments above $500 need approval."} if {
    input.facts.connection == "payments"
    "pay" in input.facts.operation.effects
    input.facts.parameters.amount > 500
}
```

The amount field must be extracted by the preset; the rule uses the units of that
field. Built-in requirements still apply, including the default approval for
payments. A custom requirement also applies when an action override allows the
operation.

An undefined approvals rule adds no requirements. A defined rule must return a
set or array of objects containing exactly `id` and `message`. IDs must start
with `owner.`, followed by an ASCII letter or digit and then letters, digits,
underscores, dots, or hyphens. Messages must be nonempty strings. Repeated
identical entries are accepted; conflicting messages for one ID, malformed
entries, and evaluation errors refuse the request. Owner requirements add to
built-in checks and never stand in for `allow`.

`gaps` contains the remaining `{id, message}` objects, including
explanations for built-in requirements. Saved rules carry them as `requirements`;
only each requirement's ID grants authority. Messages are for display.
Saved approvals waive IDs for the same facts version, connection, operation, and scope.
A rule that names no `operation` covers its action and every action beneath it,
`parameters` limit it to requests that carry those values, `allow = true` allows
what it covers whatever the identity's access says, and `uses` and `expires` end it.
Use a stable ID for each requirement. A new requirement that appears while a
request waits cannot be covered by an approval of the earlier requirements.
Saved approvals survive policy and data edits: a requirement they do not name
still asks. An edit to a connection's setup or preset removes its saved approvals.

An access block's `resources` table sets access to the resources a connection's requests act on,
by kind, then selector. A selector is a resource's name in which `*` matches any run of characters
within one part and `**` any run across the parts of a last part that is a path, such as `tinfoilsh/noise`,
`tinfoilsh/api-*`, `tinfoilsh/*` or `tinfoilsh/noise/docs/**`, and holds a level and actions. No other
character is special, and `?`, `[`, `]`, `{`, `}` and `\` are refused, as in private patterns. Unless every part is `*`, its
first part is written in full where it has more than one part or its kind holds another, such
as an organization. A resource gets the access of the most specific selector that matches it, the one
with the most characters besides `*`, then the fewest `*`, on its own kind before the kinds that hold it and the identity's own before its
groups', or the identity's access where that is more permissive, so `off` keeps a broader selector
from a resource. A request gets the least of what its resources get. A selector reaches only
requests that name its resource, under the name they give it: one on a Slack channel's ID misses a
request that gives its name, and one on a branch leaves a request that names only the repository
to the repository's access. A request that leaves a resource unnamed or acts on none, such as a
GraphQL call, is decided by the identity's access alone.

Approval rules can inspect `data.perimeter.base_gaps`, the remaining built-in
requirements after saved waivers. Allow rules can inspect `data.perimeter.gaps`,
which also includes custom requirements. An approval rule that depends on the
final gaps or requirements is recursive and is rejected when the policy is compiled.
Custom requirements can pause operations and connection admission.

Configuration publication requires compiled connections, presets, selectors, and
Rego. Request handlers accept those compiled types and never compile on demand.
`facts.Facts.Snapshot` encodes facts with `encoding/json` and decodes independent
audit and policy views with `facts.DecodeNumbers`. The audit view retains the original
encoding, including exact numbers and JSON omission rules.
OPA receives a fresh lazy object for each evaluation.

`monitor.transact` owns configuration publication, labels, approval
records, and stream retirement under one mutex. Connector requests read the
current configuration and label, evaluate, record the decision and persist the
observation in one transaction.

Approval waits release the transaction. Resuming a request requires a fresh
check of the approved operation and requirement IDs. Owner HTTP bodies are read
before the transaction. Handlers explicitly capture or update state under the
lock, then write responses after it ends. Compilation and OAuth network calls
run outside the transaction.

Observations use the same commit path. Failed persistence keeps restrictive
labels in memory and marks the request refused. A later observation retries any
outstanding label write.

Rego computes `next` by joining the current label with the observation.
Admission leaves the current label unchanged. Observations continue to
record both label axes when their enforcement switches are off.

Saved approvals name their connection, operation, scope, and the requirement IDs
they waive; a disclosure requirement's ID names its audience. This schema replaces the old top-level
`operations`, `http_slots`, and `mcp_scope` fields without compatibility aliases.
Custom policies must use the facts paths above.

`facts.Version` versions the public snapshot schema and is recorded in every
saved approval. Bump it when parsing, description,
normalization, label, or approval semantics change, even if the facts schema and
Rego sources stay the same. Display-only changes do not require a bump. A version
change invalidates earlier saved approvals.

GitHub's HTTP section covers REST, Git smart HTTP, and GraphQL. The GitHub MCP
preset's section extracts repository identifiers. Both presets mark repositories
public unless the connection's private repository patterns match them. Unlisted API requests
remain unknown.

For an API without a preset, choose **Add connection → API → Custom API**. Its API
address limits requests to the configured origin and path. Permissions cover all
requests within that address, including changes and deletions. There is no
read-only access option.

API catalogs use resource parents and capability leaves. The most specific
permission override wins. The connection and agent views display the same hierarchy.
The [preset generator](../../../dev/presets/README.md) reads these files as its baseline
and writes proposals under `dev/presets/`. Edit accepted definitions here.
Authorization rules live in `../config/policy.go`; owner Rego policies live in
`config.policies`.

The SFTP, MQTT, and NATS presets include setup forms and operation permissions.
See [file and broker protocols](../docs/file-and-broker-protocols.md) for supported
commands, limits, and scoped owner policies.

IMAP and Redis destinations require `imaps://` and `rediss://` URLs. Configuration
validation rejects plaintext and unknown schemes before a connection starts.

`dev/setup`, also called by `dev/sandbox`, seeds a fresh store with only the
credential-free Web connection. Set `MONITOR_CONFIG=/path/to/config.json` to import
an initial config. Later runs keep stored connections, credentials, and permissions.
`monitor.example.json` contains placeholders and is never imported automatically.
