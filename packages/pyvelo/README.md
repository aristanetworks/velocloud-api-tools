# pyvelo

Python SDK for the VeloCloud Orchestrator (VCO) API. Pydantic-typed
client, request/response schemas, enums, models, an engine for configuration
files (`pyvelo.manage`), Polars frames (`pyvelo.frames`), and resolvers
(`pyvelo.resolvers`) that turn entity names and IDs into identities.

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
| `pyvelo.core` | `VcoModel` base class, layer models (`Layered`, generic over a layer: `Edge`, `Profile`, `Effective` or `Composed`) and their field kinds (`Inheritable`, `Additive`, `Unconverted`, and `EdgeOnly` / `ProfileOnly` subscripted), `Default` (the display default of an `Inheritable` field), `Owned` with its encodings `ByPresence` and `ByFlag` (`Encoding` is either), coupled groups (`MemberOf`, `OwnedGroup`, `GroupHandle`), `effective_view` (computes `Data[Effective]` from an edge layer and its profile layer: each value a `Resolved` with its `Origin` `EDGE`, `PROFILE` or `FACTORY` and its `source`, read-only), `effective_dump` (the view as wire JSON, and the `Resolved` of each wire path in it) and `Authority` (marks an `Inheritable` field whose effective value is the profile's whenever a rule on the profile's value holds), `field_kind`, `FieldKind` and `Kind` (what a field of such a model is, and the names of its kinds), `kind_default` (the default of an `EdgeOnly`, `ProfileOnly`, `Additive` or `Unconverted` field) and `unwrap` (the value an `Owned` stores; any other value as it is), field markers (`KeyField`, `FixedList`, `Resolvable` (an identity type and an accessor of it, checked against the field's type at class creation), `NameOf`, `OverrideFlag`, `Alias`, `Normalizer`, `ConfigContext`, `ContextDefault`), input conversions (`NoneIsMissing`, `CoerceInt`, `DefaultingModel`, `DefaultingScalar`), `Secret` (marks a field that holds a secret), `OwnsRef` and `RefOnly` (mark the data field a ref row goes with, and a field that stands for a ref row and is never dumped or read from data), `Provides` and `RefersTo` (mark a list whose items a set of names refers to, and a field that holds one of them), `HubRole` (marks a list of hubs by the role it gives), `get_owns_ref`, `get_ref_only`, `get_provides`, `get_refers_to`, `get_hub_role` and `get_fixed_list`, `is_secret` and `hide_secrets(model, path, value)` (the value with each secret shown as `HIDDEN`, `"***"`), identity types (`EdgeId`, `SegmentId`, `ProfileId`, …; for a hub `HubIdentity`, `HubName`, `HubLogicalId` and `HubService`), `Path` and `Key` (the parts of a location in a document) and `key_text`, `list_kind` and `ListKind`, `is_positional` and `get_name_of`; facts about a field for a schema view: `wire_name` (the JSON key it is written under), `python_name` (the field a key names), `field_models` (the model classes its value, its list items or its map values can be), and `Model.context(level)`, whose entries say whether a field exists at edge or at profile level (`is_present`) |
| `pyvelo.manage` | The engine for configuration files: it compares the files with a VCO, plans the changes and applies them (`python -m pyvelo.manage`). It does not drop a VPN hub, or take backhaul from it, while a business policy rule still uses it. When only backhaul is taken, an edge's own rule is found only if the VCO lists the edge as using the hub; it does not for a rule that was saved through the API without a reference to the hub. |
| `pyvelo.view` | Read-only answers about what a tenant's edges are configured to do, in text small enough for a model to read whole; each answer says what it could not show |
| `pyvelo.resolvers.base` | `Resolver` Protocol (one type parameter, the identity), `BaseResolver`, `ResolverRegistry` (`lookup`, `lookup_by`, `resolve`, `find`, `identities`), `ResolverContext`, `ResolutionError` |
| `pyvelo.resolvers.*` | Concrete resolvers: edge, segment, profile, address_group, application, service_group, license, link, network_service, hub |
| `pyvelo.testing` | Test fixtures: `FakeEdge`, `FakeSegment`, `MockVcoClientFactory`, `make_jsonrpc_response`, `make_transport`; `network_segment_wire`, one item of a `getEnterpriseNetworkSegments` answer in wire keys, to parse with `NetworkSegment.model_validate` and hand a segment resolver as the VCO gives it (`make_segment_resolver` builds one) |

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

A model field that holds an ID of an identity, which a name can stand for, declares
it with `Resolvable(SegmentIdentity, lambda i: i.segment_id)`: the identity type and
an accessor that reads the field of the identity whose value the field holds. The
accessor is called once, when the marker is built, on a probe that records what it
reads, so it must read one field of the identity and return it; anything else
(`lambda i: i.segment_id + 1`, two fields, a name that is not a field, the old
string form) raises `TypeError` with the accessor to write. At class creation the
field's type is checked against the field the accessor reads: every type the
identity's field allows apart from `None` must be one the field allows apart from
`None` and `MISSING` (a type fits a field that holds it or a class it subclasses, so
a `StrEnum` fits `str`; a `Literal` value fits a `Literal` field that holds it or a
field of its class, so `Literal["edgeHub"]` fits `str`; a `NewType` counts as its
supertype; a field typed `Any` or `object` is not checked), so a `uuid.UUID` field
over `SegmentIdentity.segment_id` is refused with the accessors that would fit.

An ID the loaded tables do not hold raises `ResolutionError` (a `KeyError`), as an unknown
name does, with a message such as `No segment has segment_id 99.`. An ID key returns
the identity registered under that ID, also when another identity of the same name was
registered after it. For `lookup` and `resolve`, a type with no registered resolver
raises `LookupError`, which is not a `ResolutionError`; `lookup_by` raises
`ResolverNotLoadedError` for it. A lookup that needs a load not yet done raises
`ResolverNotLoadedError`. A `ResolutionError` has `name`, `identity_type` (always the
identity class) and `candidates` (the names its message lists).

## Reading and writing a configuration module

`client.configuration` reads a configuration with its modules, each parsed into
its model. A key no model knows is kept in `module.raw_data`, the data as read.
To change a configuration, use `pyvelo.manage`.

`update_configuration_module` is the low-level request the engine sends. Given
the `version` that was read, the VCO stores the update only when the module
still has it, and `ConfigConflictError` is raised when it does not. The error
has the `module_id`, the `version`, the VCO's `detail`, and `skipped`, which is
`True` when the VCO answered that it changed no row: it kept its data, but
stored the refs it was sent.

### Device settings fields read from ref rows

A ref row sits beside a module's `data`, keyed by ref name, and associates the
module (usually one of its segments) with an enterprise object.
`SegmentAuthentication.service`, `DnsPrimaryProvider.service` and
`DnsBackupProvider.service` hold a value only such a row says: the data has a
stub (`{"ref": "deviceSettings:dns:primaryProvider"}`) and nothing that names the
provider. That `service` is the network service of the row of the stub's ref
name for the segment the provider sits in (`deviceSettings:authentication`,
`deviceSettings:dns:primaryProvider` or `deviceSettings:dns:backupProvider` when
the stub has none). It is never part of `data` on the wire, and a `service` key
in the data is not read.

A module is filled when it is validated with both its data and its refs: `None`
means the segment has no row. A module from `getConfigurationModules` or from an
insert's `returnData` was not read with its refs (`module.refs_loaded` is
`False`), and its `service` fields are `MISSING`; a module from
`getConfiguration`, the edge stack or an update's `returnData` is loaded, and an
absent `refs` key means no rows.

`module.refs` is read-only. `module.refs = ...` raises a `ValidationError`, and
the rows (`ConfigurationRef` and its subclasses) and the device settings refs
container are frozen: a ref name that holds several rows holds a tuple of them.

## Layers and ownership

A configuration module is read at two stored layers, and a model that is
`Layered` has one class for each: `FirewallData[Edge]` holds what an edge
stores, `FirewallData[Profile]` what a profile stores, `FirewallData[Effective]`
(computed by `effective_view`, read-only) what the edge shows once its profile
is applied, and `FirewallData[Composed]` what the VCO composes for an edge
(`edge/getEdgeConfigurationModules`, read-only). The firewall and QoS modules
are layered so far: `QosData[Edge]`, `QosData[Profile]` and
`QosData[Composed]`, with `QosSegment` and `QosConfigurationModule` typed the
same way; a segment's `web_proxy` is the one QoS field still `Unconverted`
(see "QoS"). A model needs its layer: a class
without one raises `TypeError` when it is validated or built. Each field of
such a model has a kind, which says what it is at each layer:

| Kind | Edge | Profile | Meaning |
|---|---|---|---|
| none (structural) | the value | the value | the same at both layers (`segments`, a segment's `segment`) |
| `Inheritable[T]` | `Owned[T]` | `T` | the edge may override what the profile provides |
| `Additive[list[T]]` | `list[T]` | `list[T]` | the edge's items come ahead of the profile's, which are not copied into the edge |
| `EdgeOnly[T]`, `ProfileOnly[T]` | `T` or absent | absent or `T` | the field belongs to one layer |
| `Unconverted[T]` | `T` | `T` | inheritance not declared yet: as the field has always been |

`Owned[T]` is what an `Inheritable` field holds on the edge layer. `stored` is
what the edge holds at the key (a value, `None` for a stored JSON `null`, or
`MISSING` when the key is absent); `is_local` says whether that counts as the
edge overriding the profile (for the firewall: the key is present and not
`null`, so `false`, `0` and `{}` are local); `local` is `stored` when it is
local and `MISSING` otherwise. A `null` is kept as read and does not count as
local. An assignment to the field (`data.syslog_forwarding = True`) raises
`TypeError`, because it would lose who owns the value. An `Owned` is not a
condition: a test of it (`if data.syslog_forwarding:`) raises `TypeError`, as it
would be true whatever the edge holds, and `data.syslog_forwarding == True` is
`False`, as an `Owned` equals only another `Owned`. Read `local`, `stored` or
`is_local`; the value the edge runs with is `effective_view(edge_data,
profile_data).syslog_forwarding.value`, and a `Resolved` is not a condition
either. The models are for reading: a change to a configuration goes through
`pyvelo.manage`.

### The firewall

The module-level values of the firewall are `Inheritable` and stored by
presence. Their wire keys are as they have always been (`firewall_enabled`,
`firewall_logging_enabled`, `syslog_forwarding`, `stateful_firewall_enabled` and
`atp_enabled` in snake case; the rest in camel case).

| Field | Group | Display default |
|---|---|---|
| `firewall_enabled` | | `true`; the effective value is `false` whenever the profile's is |
| `firewall_logging_enabled` | | `false` (`null` is a stored value that is not local) |
| `syslog_forwarding` | | `false` |
| `services` | | the template's `services`; the whole object is local or inherited, its children are never filled from the profile |
| `stateful_firewall_settings`, `stateful_firewall_settings_v6`, `stateful_firewall_enabled` | `stateful` | the template's settings; `false` |
| `network_protection_settings`, `network_protection_settings_v6` | `network_protection` | the template's settings |
| `atp_enabled`, `security_features` | `atp` | `false`; the template's features |

`inbound` and `inbound_v6` are `Unconverted`, as is a segment's
`firewall_logging_enabled`. A segment's `outbound` is `Additive`: the edge's
own rules, in the order the caller gives them, with no profile rule copied in.

The fields of a group are local or inherited together: a group with some members
inherited and others local is a state the VCO UI does not recognize. On the edge
layer `data.stateful`, `data.network_protection` and `data.atp` are handles whose
`is_local` says whether the group is the edge's own (its anchor member is local).

The profile layer has plain values and no group handles. A key it does not
store reads as its display default and is not written: the profile's dump
writes a field only when it was read from data, assigned, or changed in place
to something other than the default. So `profile.data.atp_enabled = False`
on a profile whose raw data lacks the key writes `"atp_enabled": false`.

A display default is what a value is when nothing stores it: the profile
layer's reading of an absent key, and the `FACTORY` origin of an effective
value. It comes from the profile template the library ships
(`new_segment_templates.json`, its `firewall.module` part, read by
`module_template_value("firewall", key)` in
`pyvelo.client.models.configuration.template_defaults`), so an untouched profile
displays `stateful_firewall_enabled` and `firewall_logging_enabled` as `false`
and `networkProtectionSettings.icmpBasedAttacks.enablePingOfDeath` as `true`.
A `FACTORY` value is never in a dump of the profile layer: nothing stored it.

SSH access (`services.ssh`, an `SshService`) has one allow list,
`allow_selected_ip`, which holds IPv4 and IPv6 addresses alike. SNMP and the
local UI have a second list for IPv6, `allow_selected_ip_v6`. `ssh` has no
`allow_selected_ip_v6`, because the Edge reads none for SSH. A stored
`allowSelectedIpV6` on SSH is kept in `raw_data`, like any key the models do not
know.

The ICMP service (`services.icmp`) is not modeled, because the Edge does not use
it. A stored one is kept in `raw_data`, like any key the models do not know. The
display default of `services` carries no `icmp`, even though the template has one.

### QoS

The module-level values of QoS are `Inheritable` and stored by presence, as the
firewall's are, with the template's display defaults
(`module_template_value("QOS", key)`); none of them is in a group. Their wire
keys are `serviceRateLimit` and `qoe`.

| Field | Display default |
|---|---|
| `service_rate_limit` | the template's: disabled, `percent`, `1`. A disabled limit the edge stores is local |
| `qoe` | the template's latency thresholds |

`qosClientConnector` (an edge's Client Connector settings) is not modeled. A
stored one is kept in `raw_data`, like any key the models do not know.

A segment's fields are these kinds:

| Field | Kind | Meaning |
|---|---|---|
| `rules` | `Additive` | the edge's own rules, in the order the caller gives them; the profile's are not copied in, and the effective view lists the edge's first, then the profile's |
| `defaults` | `ProfileOnly` | the profile's four fixed rules; an edge segment holds none |
| `cos_mapping` | `Inheritable`, by flag | see below |
| `web_proxy` | `Unconverted` | as it has always been |

`cos_mapping` is stored by its flag, `override`. The object is local when it is
present and `override` is true. An edge object stored with `override: false` is
kept as read and is not local, yet the VCO applies a present edge object without
reading its flag, so the effective view shows it as the edge's (`Origin.EDGE`): `is_local == False` does not mean the edge inherits.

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
| `await p.collect(n)` | `Collected(items, truncated, reason, scanned, matched, missing, rest)` with at most `n` items; `rest` reads on from where the collect stopped, or is `None`. |
| `async for items in p.batches(n)` | Lists of at most `n` items, each collected where the one before stopped. |

A paged operation read from a client group can also start from a saved cursor
(`client.enterprise.get_enterprise_edges.resume(link)(enterprise_id=1)`), and one
the VCO counts has `count(...)`, which takes the same fields and filters.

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

## Concurrent read errors

When several series buckets or name lookups fail together, `FrameReader`
raises the first reported error directly. For example, if two buckets both
return VCO errors, `except VcoError` still catches the failure. Which bucket
fails first can vary. The original `ExceptionGroup` is available through
the error's `__context__` for diagnostics.

`VcoClient.read_enterprise_events()` and `FrameReader.collect_events()`
raise a single event-slice failure directly. If multiple slices fail before
cancellation finishes, they raise an `ExceptionGroup` containing those errors.

## Timeouts and cancellation

`VcoClient(timeout=15)` gives HTTPX 15 seconds for each connect, pool, read
or write wait. A single read can span many requests. Use `asyncio.timeout()`
or `anyio.fail_after()` to bound the whole operation, including queues,
pagination, rate limits and retries.

```python
import asyncio

from pyvelo.client import VcoClient
from pyvelo.frames import FrameReader


async def collect(host, token, enterprise_id, interval):
    async with VcoClient(host, token, timeout=15) as client:
        reader = FrameReader(client, enterprise_id=enterprise_id)
        async with asyncio.timeout(120):
            return await reader.collect_events(interval)
```

For a shared deadline, compute `deadline = asyncio.get_running_loop().time() + 120`
once and use `asyncio.timeout_at(deadline)` around each operation. Consume lazy
pages inside the timeout. An expired operation budget raises `TimeoutError`.
An HTTP phase timeout raises `httpx2.TimeoutException` and stops event probes.

The application owns cancellation. On AnyIO's asyncio backend, a task group
can stop several streams together. Keep the client open until the workers exit.

```python
import anyio


async def follow(host, token, enterprise_ids, shutdown, save_batch):
    async with VcoClient(host, token) as client:

        async def consume(enterprise_id):
            async for batch in client.event.stream_events(enterprise_id):
                await save_batch(enterprise_id, batch)

        async with anyio.create_task_group() as workers:
            for enterprise_id in enterprise_ids:
                workers.start_soon(consume, enterprise_id)
            await shutdown.wait()
            workers.cancel_scope.cancel()
```

Here `shutdown` is an application event such as `asyncio.Event()`. Cancelling
the group can also interrupt `save_batch`. Persist the cursor with the batch
so a restart resumes from the last committed batch. Cancellation cannot undo
a write that reached the server. Native asyncio callers can cancel their
tasks directly and let `asyncio.CancelledError` propagate.

When HTTP cleanup starts under AnyIO cancellation, pyvelo gives it a
five-second grace period. This includes an explicitly supplied
`httpx2.AsyncHTTPTransport`. The deadline is cooperative and cannot interrupt
a transport's own shield. A direct `asyncio.Task.cancel()` can interrupt
pyvelo's shield.

If your transport defines its own `__aenter__`, it must shield any necessary
cleanup itself so it can exit its cancel scopes innermost first.

## WebSocket ownership

`async with client.websocket() as ws` borrows the client's shared diagnostics
connection. Nested and concurrent callers share a handshake. Leaving a block
keeps the connection open for the next caller. Exiting the client closes it.
Use `await client.close_websocket()` to disconnect everyone early and fail
pending requests. The next call to `client.websocket()` creates a new socket.

The VCO identifies replies by action, device and, for a diagnostic, test name.
Wait for an outstanding request to finish before sending another with the same
reply key. The client rejects duplicates with `VcoWebSocketError`.

A directly constructed `VcoWebSocket` closes when its last context exits.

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

`packages/pyvelo/tests/test_layer_typing.py` is a typing module: its `_cases`
function is never called, and basedpyright is its test. Each `assert_type` is a
cell of the kind table in "Layers and ownership" (what a field gives on each
layer), and each `# pyright: ignore` marks an access the table forbids. The
module turns on `reportUnnecessaryTypeIgnoreComment`, so an ignore that hides
no error is an error too, and a change that makes a forbidden access legal
fails the check.
