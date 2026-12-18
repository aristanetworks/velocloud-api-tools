# pyvelo

Python SDK for the VeloCloud Orchestrator (VCO) API. Pydantic-typed
client, request/response schemas, enums, models and resolvers (`pyvelo.resolvers`).
A configuration module's `data` and `refs` are the JSON the VCO sends.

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
| `pyvelo.core` | `VcoModel` base class, field markers (`Resolvable`, `Alias`, `Secret`), input conversions (`NoneIsMissing`, `CoerceInt`), identity types (`EdgeId`, `SegmentId`, `ProfileId`, …; for a hub `HubIdentity`, `HubName` and `HubLogicalId`) and `wire_name` (the JSON key of a field) |
| `pyvelo.core.json` | JSON helpers: the `Json` type, the `ABSENT` marker, `same_json`, `json_token` and `copy_json` |
| `pyvelo.wire` | Raw VCO data for bindings: device families (`pyvelo.wire.families`) and new-item templates (`template`) |
| `pyvelo.resolvers.base` | `Resolver` Protocol (one type parameter, the identity), `BaseResolver`, `ResolverRegistry` (`lookup`, `lookup_by`, `resolve`, `find`, `identities`), `ResolverContext`, `ResolutionError` |
| `pyvelo.resolvers.*` | Concrete resolvers: edge, segment, profile, address_group, application, service_group, license, link, network_service, hub |
| `pyvelo.testing` | Test fixtures: `FakeEdge`, `FakeSegment`, `MockVcoClientFactory`, `make_jsonrpc_response`, `make_transport`; `MockVcoClient` and `ModuleStore`, a fake VCO that holds configuration module rows and serves their reads and writes (`store_of`, `as_stored`), storing what the VCO would store by the answers recorded in `vco_answers.json` (`ANSWERS`, `ERRORS`); `network_segment_wire`, one item of a `getEnterpriseNetworkSegments` answer in wire keys, to parse with `NetworkSegment.model_validate` and hand a segment resolver as the VCO gives it (`make_segment_resolver` builds one) |

`VcoClient(host, token)` strips the whitespace around the token. A token that
is empty, or has a line break, a tab, another control character or a non-ASCII
character in it, raises `VcoCredentialsError` when the client is built; the
message does not show the token.

## Resolvers

A key is an `IdentityKey` of an identity type: `SegmentId`, `SegmentName` and
`SegmentLogicalId` are keys of `SegmentIdentity`, and what a key resolves to is
that type. After `await resolver.load(context)`, `registry.lookup(SegmentId(2))` and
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
service a provider field takes; else `None`).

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
with reason `scan_budget`; one stopped by `max_items` uses `max_items`. A read
that reaches its end with fewer rows than the VCO counted sets `truncated` with
reason `short_of_count`, and `missing` says how many rows it lacks. Only the
firewall log read counts them: rows a hit reply's single millisecond still lacks
after its window is read again in halves, and rows a row reply counts past an
empty last page.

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
