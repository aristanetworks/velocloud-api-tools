# pyvelo

Python SDK for the VeloCloud Orchestrator (VCO) API. Pydantic-typed
client, request/response schemas, enums, models, resolvers (`pyvelo.resolvers`), and a configuration
pipeline that plans and sends documents through the configuration engine
(`pyvelo.engine`): see "Configuration documents".

## Install

From the workspace root:

```bash
uv sync
```

As a git dependency:

```toml
[project]
dependencies = ["pyvelo"]

[tool.uv.sources]
pyvelo = { git = "https://github.com/aristanetworks/velocloud-api-tools.git", subdirectory = "packages/pyvelo" }
```

## Surface

| Module | What it provides |
|---|---|
| `pyvelo.client` | `VcoClient` (async JSON-RPC), `VcoClientProtocol`, `VcoAuth`, `get_vco_credentials` (reads `VCO_HOST` / `VCO_TOKEN`, optionally from a `.env` file with the `dotenv` extra), `VcoWebSocket` / `PendingDiagnostic`, `ExchangeHook`, request/response schemas, enums, operations, VCO data models |
| `pyvelo.core` | `VcoModel` base class (models are read-only declarations: a module's JSON is changed through documents and drafts, not by editing a model), layer models (`Layered`, generic over a layer: `Edge`, `Profile`, `Effective` or `Composed`) and their field kinds (`Inheritable`, `Additive`, `Unconverted`, and `EdgeOnly` / `ProfileOnly` subscripted), `Default` (the display default of an `Inheritable` field), `Owned` (what an `Inheritable` field holds on the edge layer), `Authority`, `field_kind`, `FieldKind`, `Kind`, `kind_default`, `layer_for` and `unwrap`, field markers (`KeyField`, `FixedList`, `Resolvable`, `NameOf`, `Alias`, `ConfigContext`, `ServerOwned`, `NewItemId`, `Positional`), defaulting helpers (`DefaultingModel`, `DefaultingScalar`), `Secret` and `is_secret`, `OwnsRef` and `RefOnly`, `Provides` and `RefersTo`, `HubRole`, the `get_*` readers of those markers, identity types (`EdgeId`, `SegmentId`, `ProfileId`, …; for a hub `HubIdentity`, `HubName`, `HubLogicalId` and `HubService`, with `HubServiceNotFoundError`) and `wire_name` and `field_models` (the JSON key of a field, and the model classes its value can be) |
| `pyvelo.engine` | the configuration engine: `schema` (the models read as one schema; `MODULE_ROOTS`), `annotations` (`Layering`, `Presence`, `Flag`, `Member`), `views` (`view`, `items`, `segment_entry`, `value_of`, `effective_of`), `draft` (`edit`, `edit_one`), `export` (`named`: a stored module as a document), `findings` (`Finding`, `PlanRefused`), `secrets` (`HeldSecrets`) |
| `pyvelo.client.plan_send` | `send_plan`, which sends a plan's rounds and checks each answer (`SaveResult`, `PlanChanged`, `UnsentValues`) |
| `pyvelo.config` | `ConfigPipeline` and `build_default_pipeline` (load → apply or edit → plan → save, and revert), `ConfigState`, `StateDraft`, `ConfigurationPlan`, `SaveResult`, `PlanChanged`, `PlanRefused`, `Finding`, `HeldSecrets`: see "Configuration documents" |
| `pyvelo.resolvers.base` | `Resolver` Protocol (one type parameter, the identity), `BaseResolver`, `ResolverRegistry` (`lookup`, `lookup_by`, `resolve`, `find`, `identities`), `ResolverContext`, `ResolutionError` |
| `pyvelo.resolvers.*` | Concrete resolvers: edge, segment, profile, address_group, application, service_group, license, link, network_service, hub |
| `pyvelo.testing` | Test fixtures: `FakeEdge`, `FakeSegment`, `mock_vco_client_factory`, `make_jsonrpc_response`, `make_transport`; `MockVcoClient` and `ModuleStore`, a fake VCO that holds configuration module rows and serves their reads and writes (`store_of`, `as_stored`), storing what the VCO would store by the answers recorded in `vco_answers.json` (`ANSWERS`, `ERRORS`); `network_segment_wire`, one item of a `getEnterpriseNetworkSegments` answer in wire keys, to parse with `NetworkSegment.model_validate` and hand a segment resolver as the VCO gives it (`make_segment_resolver` builds one) |

`VcoClient(host, token)` strips the whitespace around the token. A token that
is empty, or has a line break, a tab, another control character or a non-ASCII
character in it, raises `VcoCredentialsError` when the client is built; the
message does not show the token.

## Resolvers

A key is an `IdentityKey` of an identity type: `SegmentId`, `SegmentName` and
`SegmentLogicalId` are keys of `SegmentIdentity`, and what a key resolves to is
that type. After `await resolver.load(context)` (the pipeline loads what a
document needs), `registry.lookup(SegmentId(2))` and
`registry.lookup(SegmentIdentity, "Guest")` answer from the loaded tables,
without an event loop; `await registry.resolve(...)` answers the same. A resolver
subclass of `BaseResolver[SegmentIdentity]` overrides `lookup_key` and `_load`;
`load` is final: it runs `_load` and then sets `loaded`, which every resolver has
(the `Resolver` protocol declares `loaded` and `requires_load`; `registry.register`
refuses a resolver that lacks either with `TypeError`). `lookup` is
optional (`BaseResolver`'s serves name lookups), and its `resolve` and
`resolve_key` are final and return what the lookups return.

`registry.lookup_by(SegmentIdentity, lambda s: s.object_id, 7)` finds the first
loaded identity for which the accessor returns the value, whatever the field: one
that has no key type, or that an identity of the same name hides from the name
lookups (an Edge and a hub cluster that share a name). It scans every loaded
identity, raises `ResolverNotLoadedError` when the type has no resolver or its
resolver is not loaded, and `ResolutionError` when no identity has the value
(`No segment has the value 7.`; a UUID is printed as its text).

`registry.find(...)` takes what `lookup` takes and returns `None` where no loaded
identity has the name or the ID, so the name for an ID is
`found.name if (found := registry.find(NetworkServiceLogicalId(u))) else None`; it
still raises for a name several identities share. It raises `ResolverNotLoadedError`
for any resolver that is not loaded (load it with `resolver.load`), so `None` always
means that no loaded identity has the name or the ID.
`registry.identities(SegmentIdentity)` lists the loaded identities of a type.

A model field that takes a name where it holds an ID declares it with
`Resolvable(SegmentIdentity, lambda i: i.segment_id)`: the identity type and an
accessor that reads the field of the identity whose value the field holds. The
accessor is called once, when the marker is built, on a probe that records what
it reads, so it must read one field of the identity and return it; anything else
(`lambda i: i.segment_id + 1`, two fields, a name that is not a field, the old
string form) raises `TypeError` with the accessor to write. At class creation
the field's type is checked against the field the accessor reads: every type the
identity's field allows apart from `None` must be one the field allows apart from
`None` and `MISSING` (a type fits a field that holds it or a class it subclasses, so
a `StrEnum` fits `str`; a `Literal` value fits a `Literal` field that holds it or a
field of its class, so `Literal["edgeHub"]` fits `str`; a `NewType` counts as its
supertype; a field typed `Any` or `object` is not checked), so a `uuid.UUID` field
over `SegmentIdentity.segment_id` is refused with the accessors that would fit,
instead of failing the first time a name is resolved into it.

An ID the loaded tables do not hold raises `ResolutionError` (a `KeyError`), as an unknown
name does, with a message such as `No segment has segment_id 99.`. An ID key returns
the identity registered under that ID, also when another identity of the same name was
registered after it. For `lookup` and `resolve`, a type with no registered resolver
raises `LookupError`, which is not a `ResolutionError`; `lookup_by` raises
`ResolverNotLoadedError` for it. A lookup that needs a load not yet done raises
`ResolverNotLoadedError`. A `ResolutionError` has `name`, `identity_type` (always the
identity class), `candidates` (the names its message lists) and `wanted` (the type of
service a provider field takes; else `None`). A name in a document that no loaded
identity has is a refusal of the plan, with its rule and path, not a `ResolutionError`.

## Configuration documents

A configuration is changed by stating what a module should hold: a document,
JSON in the VCO's keys that names only what it changes. `ConfigPipeline` reads
an edge or a profile, takes documents and drafts, plans the writes and sends
them:

```python
from pyvelo.config import build_default_pipeline

pipeline = build_default_pipeline(client)
state = await pipeline.load("branch-1")  # or load_profile(...), by name or ID
state = await pipeline.apply(
    state,
    {
        "segments": {
            "Global Segment": {
                "outbound": {"web": {"action": {"allow_or_deny": "deny"}}}
            }
        }
    },
    at="firewall",
)
planned = await pipeline.plan(
    state
)  # the rounds of writes and hub calls; sends nothing
result = await pipeline.save(state, expect=planned)
```

| Call | What it does |
|---|---|
| `load(edge, *, enterprise_id=None)`, `load_profile(profile, *, enterprise_id=None)` | read each module once (an edge's profile modules too) into a frozen `ConfigState`: `target`, `units` (stored JSON, version, ID and refs of each module), `profile_units`, `facts`, `documents` |
| `apply(state, document, *, at)` | add *document* after the state's earlier documents for module *at* (`"QOS"`, `"firewall"`, `"deviceSettings"`, `"WAN"`); a plan reads a module's documents in turn, each over what the one before it gives; a document the engine refuses raises `PlanRefused` here, with each `Finding`'s rule and path |
| `edit(state)` | an async context manager giving a `StateDraft`: typed models of the state's modules (`draft.qos`, `draft.firewall`, `draft.device_settings`) edited by attribute; at the block's end each changed module is applied as `apply` does and `draft.state` is the new state |
| `plan(state, *, in_use="refuse")` | async; reads what `save` reads and gives the `ConfigurationPlan` that takes the stored units to the documents: `plan.rounds` (module writes and hub role calls, in the order the VCO needs), `plan.findings`, and by module `repairs` (stored items to repair) and `drift` (what the VCO changed where a document before stated it) |
| `save(state, *, expect=None, in_use="refuse")` | plan, check the versions read, then send the rounds; with `expect`, a plan that has changed since raises `PlanChanged` with the fresh plan and sends nothing. Gives a `SaveResult` |
| `revert(state, *, module)` | the state without that module's document; sends nothing |

A document names list items by their key (a rule by its name, a segment by its
name, a hub by its logical ID) and may carry directives: `"_op"` (`"add"`,
`"delete"`, `"replace"`, or `"merge"`, the default), `"_position"` (`"first"`,
`"last"`, or `{"before": name}` / `{"after": name}`) for an ordered list,
`"_exact"` to state a whole map, and `"_pin"` for a value an edge holds as its
own. An added item is completed from the template of what the VCO stores, and the
VCO makes its own IDs. `pyvelo.engine.export.named(root, raw, scope)` gives a
stored module as such a document; applying it plans nothing.

After each write the answer is checked against what was sent. `SaveResult`
says what happened: `ok`, `sent`, `failed`, `not_sent`, `stale` (a module
another writer changed during the save: apply the same documents again),
`lost` (edits the VCO did not store, by module), `redo` (the document that makes
them again) and `server_changes` (values the VCO changed itself). Removing a
hub other edges still use is refused unless `in_use="warn"`.

No document holds a secret. A secret set in a draft goes into the state's
`HeldSecrets` and the document holds a reference, `{"_secret": key}`, which
the sender fills only at a field marked `Secret`; a literal secret in any
document the engine reads is refused. A stored `{ENCRYPTED}` value restated as read is no
change. Secrets never appear in the repr of a state, a plan or a result.

Below the pipeline, `pyvelo.client.plan_send.send_plan` sends any plan's rounds.

## Layers and ownership

A configuration module is read at two stored layers, and a model that is
`Layered` has one class for each: `FirewallData[Edge]` holds what an edge
stores, `FirewallData[Profile]` what a profile stores, and
`FirewallData[Composed]` what the VCO composes for an edge. Each field of such a
model has a kind, which says what it is at each layer:

| Kind | Edge | Profile | Meaning |
|---|---|---|---|
| none (structural) | the value | the value | the same at both layers (`segments`, a segment's `segment`) |
| `Inheritable[T]` | `Owned[T]` | `T` | the edge may override what the profile provides |
| `Additive[list[T]]` | `list[T]` | `list[T]` | the edge's items come ahead of the profile's, which are not copied into the edge |
| `EdgeOnly[T]`, `ProfileOnly[T]` | `T` or absent | absent or `T` | the field belongs to one layer |
| `Unconverted[T]` | `T` | `T` | inheritance not declared yet: as the field has always been |

How an edge says it holds its own value is declared with the engine's
annotations (`pyvelo.engine.annotations`): `Layering("inheritable",
Presence(null_inherits=True))` where a present key is local (the firewall's
fields, QoS's `service_rate_limit` and `qoe`), `Layering("inheritable",
Flag("override", presence_wins=True))` where a flag says so (a QoS segment's
`cos_mapping`), and `Member(group)` for fields that are local or inherited
together (the firewall's stateful, network protection and ATP groups, each with
one `Member(group, anchor=True)`).

Models are read-only declarations. An `Owned[T]` read from a model gives its
`stored` value only. Who owns a value is read through a view
(`pyvelo.engine.views.view`, or `state.view(module)`: `is_local`, `local`,
and `effective_of(owned)` for the value the edge runs with) and changed in a
draft, where the intents are:

| Draft | What it does |
|---|---|
| `qos.service_rate_limit.set_local(value)` | the edge overrides the profile with this value; the document pins it (`{"serviceRateLimit": {"_pin": {...}}}`), so it stays local even when it equals the profile's |
| `qos.service_rate_limit.inherit()` | the edge stores nothing, so the profile's value applies |
| `qos.service_rate_limit.localize()` | the profile's value (or the display default) is copied in as the edge's own, pinned, and returned to be edited in place |

## Portal list methods

| Method | Use for | Source requests |
|---|---|---|
| `portal_list` | Non-paginated list endpoints | One. A complete paginated envelope is unwrapped; an incomplete one raises. |
| `portal_paginated` | The transport under `Paged`; to control paging, read a wrapper's `.pages()` | One per yielded page. |

A page reporting `more` without a cursor, a cursor the read has already sent, or a
third empty page in a row that still reports `more` raises `VcoOperationError`
instead of paging forever.

## Paged reads

A paginated wrapper returns `Paged[T]`. Nothing is sent until it is read.

| Read | Result |
|---|---|
| `await p` | Every row, as a list. |
| `async for row in p` | Rows, one page fetched at a time. |
| `async for page in p.pages()` | One list per page. |
| `await p.collect(n)` | `Collected(items, truncated, reason, scanned, matched)` with at most `n` items. |

`has_more`, `next_page_link`, `scanned`, `matched`, `truncated` and
`truncated_reason` live on the `Paged` and reset on each read. The request is
never changed, so a `Paged` can be read again from the request's own cursor.
`next_page_link` is the cursor of the page after the last one read: resuming
from it after a read stopped mid-page skips the rest of that page.

When the caller leaves `limit` unset, the page size comes from `max_items` in
`collect` and is the method's largest page otherwise. An explicit `limit` is
kept but clamped to the largest page.

`.filter(keep)` and `.map(fn)` are lazy and apply before counting. A read
without a filter has no scan budget. With one, the budget is `10 * max_items`
rows in `collect` and 20,000 rows in the other modes. `.within(n)` sets the
budget; `0` means unlimited. A read stopped by the budget sets `truncated`
with reason `scan_budget`; one stopped by `max_items` uses `max_items`.

To leave an `async for` early, wrap it so the read is closed at once:

```python
async with contextlib.aclosing(aiter(p)) as rows:
    async for row in rows:
        break
```

## Source request observations

Pass an optional synchronous `request_observer` callback to `VcoClient` to
receive a frozen `RequestObservation` for each completed transport call,
including errors and cancellation. Observations count HTTP dispatch attempts,
429 responses, limiter/retry waits, numeric Retry-After delays, source latency,
and the client's configured rate limit and retry maximum. Each pagination call
produces its own observation. The existing limiter and retry policy are unchanged.

Observations contain the endpoint path, RPC method and cursor presence, with no
host, query string, headers, credentials, cursor value or response payload. An
`http_response` outcome means HTTP completed; it does not establish RPC success,
source completeness or metric availability. The observer must be lightweight;
callback errors are logged without their contents and preserve the source result.

## Tests

```bash
uv run --package pyvelo pytest packages/pyvelo/tests
uv run basedpyright packages/pyvelo
```
