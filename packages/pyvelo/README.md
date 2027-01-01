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
| `pyvelo.core` | `VcoModel` base class; `VcoRequest`, the base of every request, which refuses a field it does not have; field markers (`Alias`, and `Resolvable`: an identity type and an accessor of it, checked against the field's type at class creation); input conversions (`NoneIsMissing`, `NoneIsZero`, `CoerceInt`); identity types (`EdgeId`, `SegmentId`, `ProfileId`, …; for a hub `HubIdentity`, `HubName` and `HubLogicalId`); the filter and sort form; `Origin`, where a value in effect comes from; `VcoVersion`; `wire_name` (the JSON key a field is written under) |
| `pyvelo.manage` | The engine for configuration files: it compares the files with a VCO, plans the changes and applies them (`python -m pyvelo.manage`). It does not drop a VPN hub, or take backhaul from it, while a business policy rule still uses it. When only backhaul is taken, an edge's own rule is found only if the VCO lists the edge as using the hub; it does not for a rule that was saved through the API without a reference to the hub. |
| `pyvelo.view` | Read-only answers about what a tenant's edges are configured to do, in text small enough for a model to read whole; each answer says what it could not show |
| `pyvelo.resolvers.base` | `Resolver` Protocol (one type parameter, the identity), `BaseResolver`, `ResolverRegistry` (`lookup`, `lookup_by`, `resolve`, `find`, `identities`), `ResolverContext`, `ResolutionError` |
| `pyvelo.resolvers.*` | Concrete resolvers: enterprise, edge, segment, profile, address_group, application, service_group, license, link, network_service, hub |
| `pyvelo.testing` | Test fixtures: `FakeEdge`, `FakeSegment`, `MockVcoClientFactory`, `make_jsonrpc_response`, `make_transport`; `network_segment_wire`, one item of a `getEnterpriseNetworkSegments` answer in wire keys, to parse with `NetworkSegment.model_validate` and hand a segment resolver as the VCO gives it (`make_segment_resolver` builds one) |

`VcoClient(host, token)` strips the whitespace around the token. A token that
is empty, or has a line break, a tab, another control character or a non-ASCII
character in it, raises `VcoCredentialsError` when the client is built; the
message does not show the token.

## Configuration files

`python -m pyvelo.manage` works on a directory of configuration files. `STATE` is
the folder in which it keeps what it last applied.

```bash
# Show what the files call for, without a VCO.
python -m pyvelo.manage plan DIR

# Show what an apply would change in the VCO, and what it would hold back. This
# only reads.
python -m pyvelo.manage plan DIR --state STATE

# Print that same plan, then apply it and report what was done.
python -m pyvelo.manage apply DIR --state STATE --commit COMMIT
```

`plan --state` marks a change that an apply would not make with `?` and says why,
for example because a setting that is saved with it cannot be read. It also says what
changed in the VCO outside these commands and what cannot be read. A run that would be
refused prints only why. It saves nothing, in the state folder either. Its exit status
is that of `drift`: 0, also when there are changes to apply; 1 when no API token is
found, or the VCO does not answer while one is chosen; 3 when the run would be refused,
also because the VCO cannot be read; 4 when a setting cannot be read; 5 when something
changed outside.

`apply` and `rollback` print their plan before they send the first change. They do
not wait for an answer: to look first, run `plan --state`.

Every command that contacts the VCO needs an API token: see
[Which token a run uses](#which-token-a-run-uses).

### Activating edges

A device becomes an edge with the edge's activation key. These commands work on the
edges that `STATE` knows, so apply the files first.

```bash
# Show the edges' activation, and the keys of those that wait for a device.
python -m pyvelo.manage activation show DIR --state STATE --all

# Let another device take the place of an activated edge, and print its key.
python -m pyvelo.manage activation reactivate DIR --state STATE edge hub-1
python -m pyvelo.manage activation reactivate DIR --state STATE edge hub-1 edge hub-2

# Take that back. The edge keeps the device it has, unless another
# was activated with the new key first.
python -m pyvelo.manage activation cancel DIR --state STATE edge hub-1

# Give an edge that waits for a device a new key, for example because its key has
# expired. The key from before stops working.
python -m pyvelo.manage activation renew DIR --state STATE edge store-1
```

```
Edge hub-1    reactivation pending  key 1111-1111-1111-1111  until 2027-01-28
Edge store-1  pending               key 0000-0000-0000-0000  until 2027-01-28
Edge store-2  activated
```

`show` also takes the names of edges, and `--json`. It prints a key only while a device
can use it: of an expired key it tells the date. The other three take names only.
If one of the edges named cannot be changed, nothing is sent for any of them. What
they print is read from the VCO after the change.

Activation is not configuration: it is not in the files, and `plan`, `apply` and
`drift` leave it alone. Run `drift` after a device of another model took an edge's
place.

`reactivate` and `cancel` need a token that may create edges, `renew` one that may
update them. The exit status is 0; 1 when the VCO cannot be read or no change worked; 3
when the command is refused and nothing was sent, for example because an edge named has
no ID in the state, or is not in the VCO and would be changed; 5 when only some changes
worked, or `show` leaves an edge out because it is not in the VCO or, with `--all`, has
no ID yet.

Keys are written to standard output only. In the VCO, everyone who may read an edge can
read its key, and the VCO's events of an activation hold it too.

## API tokens

`python -m pyvelo.manage token` makes, saves, renews and revokes API tokens of a
VCO. It keeps one token for the operator and one for each MSP and enterprise of a
VCO, in `~/.config/pyvelo/tokens.yaml` (or under `$XDG_CONFIG_HOME`). The file holds
the tokens as plain text and is private: only its owner can read it, and a file
that others have rights on is refused.

A token has all the rights of the user it was made for. For a token that may do
little, make a user that may do little first.

```bash
# Log in with a password, which is asked for, and make a token for 30 days.
# Leave out --operator for a user of an MSP or an enterprise.
python -m pyvelo.manage token create vco.example.net --username pat@example.net --operator

# Save a token that was made in the VCO's web interface.
python -m pyvelo.manage token add vco.example.net

# Show whose tokens are saved and until when they work, without their values.
python -m pyvelo.manage token list

# Replace a token by a new one, without a password. The old one is revoked.
python -m pyvelo.manage token renew vco.example.net operator

# End a token in the VCO and take it out of the file. The name can be left out
# when only one enterprise has a token.
python -m pyvelo.manage token revoke vco.example.net enterprise "Example Bakery"
```

- **Single sign-on.** A user who signs in through an identity provider has no
  password that `create` could use. Make the token in the VCO's web interface and
  save it with `add`. `renew` works for it as for any other.
- **A certificate that is not trusted**, such as a self-signed one, stops a command
  before it sends a password or a token, and its fingerprint is shown. Compare that
  with the one from the VCO's administrator, then run the command again with
  `--trust-certificate FINGERPRINT`. That one certificate is saved with the token and
  accepted from then on. When it changes, the commands stop again.
- **A timer.** `renew --expiring` renews every saved token that expires within
  7 days. Run it once a day, as the user who saved the tokens and with the same
  `XDG_CONFIG_HOME` if that is set, for example from that user's crontab:

  ```
  0 6 * * *  cd /srv/network && .venv/bin/python -m pyvelo.manage token renew --expiring
  ```

  What was renewed goes to standard output, and what needs a person to standard
  error. A token that has expired cannot be renewed; the message has the command
  that makes a new one.
- **A build server** keeps its token in a secret store, not in the file.
  `renew --print` renews the token in `VCO_HOST` and `VCO_TOKEN` and writes the new
  one, and nothing else, to standard output. The old one is revoked right after
  that, so store the output at once; a pipe that loses it loses the token:

  ```bash
  status=0
  new_token=$(python -m pyvelo.manage token renew --print) || status=$?
  [ -z "$new_token" ] || printf %s "$new_token" | your-secret-store put VCO_TOKEN || status=1
  exit "$status"
  ```

  `create --print` makes the first one. `--print` saves nothing, the certificate
  included, so one that is not trusted needs `--trust-certificate` on every run.

  Never run two renewals of one secret at the same time: each job would make a token,
  and the store keeps only one of them.

The exit status is

- 0 when all is done;
- 1 when something failed;
- 2 for a wrong argument, or one that is missing;
- 3 when the command was refused and nothing changed;
- 5 when something is left for you to do, and the message says what: a token to
  revoke, a token that does not work any more and could not be taken out of the file,
  tokens that `--expiring` could not renew beside those that it did, or an old token
  that somebody else ended during its renewal;
- 128 plus the signal's number when the command was stopped: 130 for Ctrl-C, 143 for
  SIGTERM. It first revokes a token that it made and did not save, and names what is
  left.

### Which token a run uses

`plan --state`, `apply`, `rollback`, `observe`, `drift` and `adopt` take the tokens
saved for the `vco` in `target.yaml`, and try them in this order:

1. the token of the enterprise in `target.yaml`;
2. those of the MSPs;
3. the operator's.

The first one that works, sees the enterprise and has the rights for the run is used.
For `plan --state`, `apply` and `rollback` these are the rights to make the planned
changes, for the others the rights to read. The rights of an operator's token, and of
the only token there is to try, are not compared first: the VCO refuses what it may
not do.

The plan of `plan --state`, `apply` and `rollback` starts with a `token:` line that says
whose token is used. When a token before it in the order was not used, or none is saved for the
enterprise, the lines below say why:

```
token: the MSP Example Partner (kim@example.net), because
  the enterprise Example Bakery (pat@example.net): lacks CREATE:OBJECT_GROUP
```

The other commands print these lines only in that case, to standard error.

- **Least privilege starts with the users.** A run can choose only between the tokens
  that are saved. Make the enterprise's token for a user that may do no more than your
  files need, and save an MSP's or an operator's only where runs need it.
- **With `VCO_HOST` and `VCO_TOKEN` set**, as on a build server, a run uses that token
  and does not read the file. Setting only one of them is an error.
- **Renewing during a run.** `renew` ends the old token at once, so it refuses a token
  that a running command uses, with exit status 3, and does not wait. Run it again when
  that command has ended. `renew --expiring` still renews the others and ends with 5, or
  with 1 when it could renew none. A run that starts during a renewal waits for it and
  uses the new token. `revoke`, and `create` and `add` with `--replace`, end a token even
  while a run uses it. Two kinds of runs are not noticed by `renew`: one with the same
  token in `VCO_TOKEN`, and one that cannot write in the folder of the tokens file, such
  as in a container that has it read-only.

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

`EnterpriseResolver` finds a customer by its name. It loads every enterprise that the
token can see: all of the VCO for an operator's token, the MSP's own for an MSP's, and
the one enterprise for an enterprise's. It loads one enterprise alone when the client
is bound to it or `ResolverContext(enterprise_id=...)` names it.

```python
from pyvelo.client import VcoClient
from pyvelo.resolvers import EnterpriseResolver
from pyvelo.resolvers.base import ResolverContext

async with VcoClient(host, token) as client:
    customers = EnterpriseResolver(client)
    await customers.load(ResolverContext())

    acme = client.for_enterprise(customers.lookup("Acme"))
    edges = await acme.enterprise.get_enterprise_edges()

    for customer in customers.identities():
        one = client.for_enterprise(customer)
        print(customer.name, len(await one.enterprise.get_enterprise_edges()))
```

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

## Many enterprises

An operator's or an MSP's token works on many enterprises.
`client.for_enterprise(enterprise)` gives a client for one of them. It takes an ID or
an `EnterpriseIdentity`, sends nothing itself, and shares the connection, the rate
limit and the retries of the client it comes from. It works as long as that client is
open.

```python
async with VcoClient(host, token) as client:
    acme = client.for_enterprise(7)
    edges = await acme.enterprise.get_enterprise_edges()
    series = FrameReader(acme)
```

Its requests carry its enterprise. These are refused before anything is sent:

- A request that names another enterprise: `OtherEnterpriseNamedError`.
- An operation that cannot name one enterprise, or whose answer the VCO does not
  narrow to the one that is named: `NotForOneEnterpriseError`. Examples are the token
  calls, the list of all enterprises, and gateway status. Call them on the whole
  client, which is `acme.whole`.
- `execute_vco_api` and `websocket`, which are on the whole client only.

A few reads about the VCO itself, such as its version, are sent as they are.

pyvelo checks which enterprise a request names, not who owns the objects in it. An
object ID, or a reference inside a module's data, is sent as you give it.

Naming `enterprise_id` on each call of the whole client works as well.

## Reading and writing a configuration module

The client gives a configuration as the JSON the VCO sent, in plain `dict`, `list`
and `tuple`: pyvelo has no models of what a module holds.

| Call | Answer |
|---|---|
| `configuration.get_configuration` | The configuration, a `dict`; ask for its `modules` with `with_` |
| `configuration.get_configuration_modules` | Its module rows, a `list` |
| `configuration.get_configuration_module_versions` | The ID, name and version of each module |
| `edge.get_edge_configuration_stack` | The edge's own configuration and its profile's, a `tuple` of two |
| `edge.get_edge_configuration_modules` | What the VCO composes for the edge, a `dict` by module name |
| `configuration.insert_configuration_module`, `update_configuration_module` | With `return_data`, the module row as stored |
| `enterprise.get_enterprise_configurations` | The profiles, each a model; its `modules` are the module rows, a `list` |
| `enterprise.get_enterprise_edge_list` | The edges, each a model; its `wan_links`, where the VCO sends them, are a `dict` |

To read what a tenant's edges are configured to do, use `pyvelo.view`. To change a
configuration, use `pyvelo.manage`.

`update_configuration_module` is the low-level request the engine sends. Given
the `version` that was read, the VCO stores the update only when the module
still has it, and `ConfigConflictError` is raised when it does not. The error
has the `module_id`, the `version`, the VCO's `detail`, and `skipped`, which is
`True` when the VCO answered that it changed no row: it kept its data, but
stored the refs it was sent. A firewall or business policy then gets its address
and service group refs from the rules sent, even when no refs were. With
`return_data`, some VCOs answer a stale update with the unchanged row and no
error, so compare the row with what was sent.

An answer that does not confirm the update raises `VcoUnconfirmedError`: one with an
error text, with neither a module row nor a row count, or that is empty or cannot be
read. The update may have been stored all the same, so read the module again. Zero
changed rows without a `version` raise `VcoNothingChangedError`, a kind of
`VcoUnconfirmedError`.

### Ref rows

A ref row sits beside a module's `data`, keyed by ref name, and associates the
module (usually one of its segments) with an enterprise object. Which service is
a segment's DNS provider or its authentication service is only in such a row: the
data has a stub (`{"ref": "deviceSettings:dns:primaryProvider"}`) that does not
name it.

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
            events = client.for_enterprise(enterprise_id).event
            async for batch in events.stream_events():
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
