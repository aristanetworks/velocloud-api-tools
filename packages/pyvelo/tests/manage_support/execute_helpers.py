import pickle
import shutil
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Mapping
from dataclasses import replace
from ipaddress import IPv4Network
from pathlib import Path
from typing import Any, Final, NamedTuple

from fake_vco import EDGE_LIST, PROVISION, STACK, UPDATE, FakeVco, rpc
from fake_vco_seed import Row
from fill_helpers import row_named
from lab_replay import is_write
from lab_stages import SPOKE_EDGES_STAGE, snapshot
from lab_vco import RELEASE
from pyvelo.client.enums.enterprise import ObjectGroupType
from pyvelo.client.schemas.enterprise import GetObjectGroups, UpdateObjectGroup
from pyvelo.core.json import Json
from pyvelo.manage import run as run_module
from pyvelo.manage.bindings.helpers import as_list
from pyvelo.manage.execute import Executed, Stop
from pyvelo.manage.execute_context import Context, PendingRename
from pyvelo.manage.identity import ids_by_name
from pyvelo.manage.lives import lives
from pyvelo.manage.load import Documents
from pyvelo.manage.model import AddressGroup, Edge, Profile, ResourceKey
from pyvelo.manage.read import observed_flat, read_snapshot
from pyvelo.manage.run_context import context_of, reader
from pyvelo.manage.run_report import RunReport, render_report
from pyvelo.manage.schedule import schedule
from pyvelo.manage.schedule_io import plan_from
from pyvelo.manage.snapshot import Snapshot
from pyvelo.manage.state_files import opened_store
from pyvelo.manage.state_store import Store
from pyvelo.manage.steps import Step
from schedule_documents import DOCS, GROUP_ONLY, with_guest_lease, with_profile
from schedule_helpers import GROUP, HUB_AND_SPOKES, SPOKE, load
from state_helpers import assigned, stored
from wire_approx import comparable

UNCONFIRMED_ANSWER: Final[Json] = {"rows": 1, "error": "busy"}

READ: Final = "enterprise/getEnterprise"


def observed_documents(stage: str) -> Documents:
    values = {k: o.value for k, o in read_snapshot(snapshot(stage)).items()}
    return replace(
        DOCS,
        address_groups={
            k.name: v for k, v in values.items() if isinstance(v, AddressGroup)
        },
        profiles={k.name: v for k, v in values.items() if isinstance(v, Profile)},
        edges={k.name: v for k, v in values.items() if isinstance(v, Edge)},
    )


U1: Final = observed_documents(SPOKE_EDGES_STAGE)
LEASE_8: Final = with_profile(U1, with_guest_lease(U1.profiles["ut1-spoke"], 12))


async def record_all(fake: FakeVco, docs: Documents, store: Store) -> None:
    found = await reader(fake.client(), docs, store, release=RELEASE, renaming={})()
    _ = assigned(store)
    for key, observation in read_snapshot(found).items():
        store.set_id(key, ids_by_name(key.kind, found)[key.name])
        store.record(key, observed_flat(observation))


async def record_in(fake: FakeVco, docs: Documents, root: Path) -> None:
    with opened_store(root, docs.target.name) as store:
        await record_all(fake, docs, store)


async def context_for(fake: FakeVco, docs: Documents, store: Store) -> Context:
    client = fake.client()
    renaming: dict[ResourceKey, PendingRename] = {}
    reread = reader(client, docs, assigned(store), release=RELEASE, renaming=renaming)
    found = await reread()
    seen = read_snapshot(found)
    state = store.state
    planned = plan_from(
        docs,
        state.previous,
        seen,
        state.unfinished,
        lives(state, docs, seen, found).compared,
    )
    steps = schedule(planned, docs, seen).steps
    return context_of(
        client=client,
        reread=reread,
        snapshot=found,
        documents=docs,
        state=state,
        planned=planned,
        steps=steps,
        version=lambda: "v",
        renaming=renaming,
        released={},
    ).context


async def applied(docs: Documents) -> tuple[FakeVco, Store, Context]:
    fake, store = FakeVco(SPOKE_EDGES_STAGE), Store()
    await record_all(fake, U1, store)
    return fake, store, await context_for(fake, docs, store)


async def applied_writes(fake: FakeVco, docs: Documents, root: Path) -> list[str]:
    since = len(fake.calls)
    report = await run(fake, docs, root)
    assert report.ok, report
    assert await converged(fake, docs, root)
    return writes(fake, since)


def steps_of(context: Context, docs: Documents) -> tuple[Step, ...]:
    return schedule(context.plan, docs, read_snapshot(context.snapshot)).steps


def store_text(root: Path) -> dict[str, str]:
    return {
        str(path.relative_to(root)): path.read_text()
        for path in sorted(root.rglob("*.yaml"))
    }


def edit_before_call(
    reread: Callable[[], Awaitable[Snapshot]], n: int, edit: Callable[[], None]
) -> Callable[[], Awaitable[Snapshot]]:
    calls = 0

    async def wrapped() -> Snapshot:
        nonlocal calls
        calls += 1
        if calls == n:
            edit()
        return await reread()

    return wrapped


async def run_on(
    fake: FakeVco,
    docs: Documents,
    store: Store,
    *,
    limit: int | None = None,
    complete: bool = False,
) -> RunReport:
    report = await run_module.apply(
        docs,
        fake.client(),
        store,
        commit="test",
        limit=limit,
        version=lambda: "v",
        complete=complete,
    )
    if report.ok:
        assert not [key for key in store.state.unfinished if docs.get(key)]
    return report


async def run(
    fake: FakeVco,
    docs: Documents,
    root: Path,
    *,
    limit: int | None = None,
    complete: bool = False,
) -> RunReport:
    with opened_store(root, docs.target.name) as store:
        return await run_on(fake, docs, store, limit=limit, complete=complete)


def sent_since(fake: FakeVco, since: int = 0) -> list[tuple[str, dict[str, Json]]]:
    return [(m, p) for m, p in fake.calls[since:] if is_write(m)]


def updates(fake: FakeVco, since: int = 0) -> list[dict[str, Any]]:
    return [params for method, params in sent_since(fake, since) if method == UPDATE]


def writes(fake: FakeVco, since: int = 0) -> list[str]:
    return [m for m, _ in sent_since(fake, since)]


def stopped(report: RunReport) -> tuple[Executed, Stop]:
    assert report.executed is not None
    assert report.executed.stop is not None
    return report.executed, report.executed.stop


async def converged(fake: FakeVco, docs: Documents, root: Path) -> bool:
    stored, sent = store_text(root), len(writes(fake))
    report = await run(fake, docs, root)
    return (
        report.plan is not None
        and report.plan.resources == ()
        and len(writes(fake)) == sent
        and store_text(root) == stored
    )


def others(fake: FakeVco, docs: Documents) -> dict[str, Json]:
    store = fake.store
    profiles = {
        c for c, row in store.configurations.items() if row.get("name") in docs.profiles
    }
    edges = {e for e, row in store.edges.items() if row.get("name") in docs.edges}
    configurations = profiles | {store.stacks[e].edge for e in edges}
    groups = set(docs.address_groups)
    found: dict[str, Json] = {}
    for number, row in store.rows.items():
        if row["configurationId"] not in configurations:
            found[f"module {number}"] = comparable(row)
    for number, row in store.objects.items():
        owned = (
            row.get("edgeId") in edges
            or row.get("configurationId") in configurations
            or (row["type"] == "address_group" and row["name"] in groups)
        )
        if not owned:
            found[f"object {number}"] = comparable(row)
    return found


def settings_of(fake: FakeVco) -> dict[str, Json]:
    store = fake.store
    modules: dict[int, dict[str, Json]] = {}
    for row in store.rows.values():
        found = modules.setdefault(row["configurationId"], {})
        found[row["name"]] = comparable(row)
    own = {stack.edge for stack in store.stacks.values()}
    settings: dict[str, Json] = {
        f"profile {row['name']}": modules.get(number, {})
        for number, row in store.configurations.items()
        if number not in own
    }
    for number, row in store.edges.items():
        stack = store.stacks[number]
        settings[f"edge {row['name']}"] = {
            "profile": store.configurations[stack.profile]["name"],
            "modules": modules.get(stack.edge, {}),
        }
    return settings


def _chosen(cases: dict[str, int], only: str | None) -> dict[str, int]:
    return cases if only is None else {s: n for s, n in cases.items() if s == only}


async def finished_after_each_stop(
    start: tuple[FakeVco, Path], files: Path, *, only: str | None = None
) -> None:
    docs, saved, (_, state) = load(files), pickle.dumps(start[0]), start

    def fresh(name: str) -> tuple[FakeVco, Path]:
        fake = pickle.loads(saved)
        assert isinstance(fake, FakeVco)
        return fake, shutil.copytree(state, state.with_name(f"{state.name}-{name}"))

    fake, root = fresh("unstopped")
    since = len(fake.calls)
    report = await run(fake, docs, root)
    assert report.ok, render_report(report)
    assert report.executed is not None
    steps, sent = report.executed.done, writes(fake, since)
    wanted = settings_of(fake)
    wanted_building = stored(root).building
    writes_n = range(1, len(sent) + 1)
    limits = _chosen({f"stopped after step {n}": n for n in range(1, steps)}, only)
    lost = _chosen({f"answer lost to write {n}": n for n in writes_n}, only)
    unconfirmed = _chosen({f"write {n} not confirmed": n for n in writes_n}, only)
    if only is not None and not (limits or lost or unconfirmed):
        raise LookupError(only)

    async def finish(fake: FakeVco, root: Path, stop: str) -> None:
        report = await run(fake, docs, root)
        assert report.ok, f"{stop}: {render_report(report)}"
        assert await converged(fake, docs, root), stop
        assert settings_of(fake) == wanted, stop
        assert stored(root).building == wanted_building, stop

    async def unconfirmed_write(number: int, stop: str, *, gone: bool) -> None:
        method = sent[number - 1]
        fake, root = fresh(f"unconfirmed-{number}-{'gone' if gone else 'kept'}")
        occurrence = sent[:number].count(method)
        if gone:
            fake.leave_unchanged(method, nth=occurrence)
        fake.answer_next(method, UNCONFIRMED_ANSWER, nth=occurrence)
        report = await run(fake, docs, root)
        assert report.executed is not None
        if gone:
            assert report.executed.stop is not None, stop
        await finish(fake, root, stop)

    for stop, limit in limits.items():
        fake, root = fresh(f"limit-{limit}")
        report = await run(fake, docs, root, limit=limit)
        assert report.executed is not None
        assert report.executed.done == limit
        await finish(fake, root, stop)
    for stop, number in lost.items():
        method = sent[number - 1]
        fake, root = fresh(f"lost-{number}")
        fake.lose_next(method, nth=sent[:number].count(method))
        report = await run(fake, docs, root)
        assert report.executed is not None
        assert report.executed.stop is not None
        await finish(fake, root, stop)
    for stop, number in unconfirmed.items():
        await unconfirmed_write(number, stop, gone=False)
        await unconfirmed_write(number, stop, gone=True)


class _Prepared(NamedTuple):
    fake: bytes
    files: Mapping[Path, bytes]


_PREPARED: Final[dict[bytes, _Prepared]] = {}


async def prepared(
    inputs: object, root: Path, prepare: Callable[[], Awaitable[FakeVco]]
) -> FakeVco:
    key = pickle.dumps(inputs)
    if (held := _PREPARED.get(key)) is None:
        fake = await prepare()
        files = {
            path.relative_to(root): path.read_bytes()
            for path in root.rglob("*")
            if path.is_file()
        }
        held = _PREPARED[key] = _Prepared(pickle.dumps(fake), files)
    else:
        for name, content in held.files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            _ = path.write_bytes(content)
    fresh = pickle.loads(held.fake)
    assert isinstance(fresh, FakeVco)
    return fresh


async def applied_to_an_empty_vco(docs: Documents, root: Path) -> FakeVco:
    async def prepare() -> FakeVco:
        fake = FakeVco()
        assert (await run(fake, docs, root)).ok
        return fake

    return await prepared(docs, root, prepare)


async def u1_applied(tmp_path: Path) -> tuple[FakeVco, Path]:
    root = tmp_path / "state"
    return await applied_to_an_empty_vco(DOCS, root), root


class Applied(NamedTuple):
    name: str
    documents: Documents
    report: RunReport


async def chain(
    fake: FakeVco, root: Path, sets: Iterable[tuple[str, Path]]
) -> AsyncIterator[Applied]:
    for name, folder in sets:
        docs = load(folder)
        yield Applied(name, docs, await run(fake, docs, root))


def lower_default_rule(row: dict[str, Any]) -> None:
    qos = row["data"]["segments"][0]["defaults"][0]["action"]["QoS"]
    for scheduler in ("rxScheduler", "txScheduler"):
        qos[scheduler]["priority"] = "low"


def fail_read_after(fake: FakeVco, method: str, nth: int) -> None:
    count = 0
    before = fake.after.get(method)

    def arm(params: dict[str, Any], result: Any) -> None:
        nonlocal count
        if before is not None:
            before(params, result)
        count += 1
        if count == nth:
            fake.fail_next(READ)

    fake.after[method] = arm


async def group_row(fake: FakeVco, name: str) -> tuple[int, list[dict[str, Json]]]:
    rows = await fake.client().enterprise.get_object_group_rows(
        GetObjectGroups(enterprise_id=1, type_=ObjectGroupType.ADDRESS_GROUP)
    )
    row = next(row for row in rows if row["name"] == name)
    return row["id"], row["data"]


async def rename_group(fake: FakeVco, new: str) -> None:
    number, data = await group_row(fake, GROUP.name)
    await fake.client().enterprise.update_object_group.send(
        UpdateObjectGroup(id_=number, name=new, data=data, enterprise_id=1)
    )


async def edit_group(fake: FakeVco, name: str = "elsewhere") -> None:
    number, data = await group_row(fake, GROUP.name)
    edited = [{**data[0], "ip": "10.7.0.0"}, *data[1:]]
    await fake.client().enterprise.update_object_group.send(
        UpdateObjectGroup(id_=number, name=name, data=edited, enterprise_id=1)
    )


GROUP_X: Final = ResourceKey("AddressGroup", "ut1-dc-x")
GROUP_FILE: Final = "objects/address-groups/ut1-dc-servers.yaml"


def group_folder(root: Path) -> Path:
    folder = root / "docs"
    (folder / GROUP_FILE).parent.mkdir(parents=True)
    for name in ("target.yaml", GROUP_FILE):
        _ = shutil.copyfile(HUB_AND_SPOKES / name, folder / name)
    return folder


def leave_group(folder: Path) -> None:
    (folder / GROUP_FILE).unlink()
    with (folder / "target.yaml").open("a") as file:
        _ = file.write(f"stop_managing:\n  address_groups: [{GROUP.name}]\n")


def device_settings_row(fake: FakeVco, configuration: int) -> Row:
    (settings,) = (
        row
        for row in fake.store.rows.values()
        if row["configurationId"] == configuration and row["name"] == "deviceSettings"
    )
    return settings


def stack_reads(fake: FakeVco, edge: int, since: int = 0) -> int:
    return sum(
        1
        for method, params in fake.calls[since:]
        if method == STACK and params["edgeId"] == edge
    )


def edge_lists_with_configuration(fake: FakeVco, since: int = 0) -> int:
    return sum(
        1
        for method, params in fake.calls[since:]
        if method == EDGE_LIST and "configuration" in as_list(params.get("with"))
    )


def provision_spoke(fake: FakeVco, name: str) -> int:
    params = {
        "configurationId": configuration_named(fake, "ut1-spoke"),
        "name": name,
        "modelNumber": "edge6X0",
        "edgeLicenseId": fake.store.object_store.licenses[0]["id"],
    }
    return rpc(fake, PROVISION, params)["result"]["id"]


def edge_named(fake: FakeVco, name: str) -> int:
    (found,) = (n for n, row in fake.store.edges.items() if row["name"] == name)
    return found


def configuration_named(fake: FakeVco, name: str) -> int:
    rows = fake.store.configurations.items()
    (found,) = (n for n, row in rows if row["name"] == name)
    return found


def edge_configuration_named(fake: FakeVco, name: str) -> int:
    return fake.store.stacks[edge_named(fake, name)].edge


def make_cloud_security_unreadable(fake: FakeVco, profile: str) -> Json:
    settings = device_settings_row(fake, configuration_named(fake, profile))
    stored = settings["data"]["segments"][0]["css"]
    was = stored["provider"]
    stored["provider"] = {"unknown": 1}
    return was


def make_segments_unreadable(fake: FakeVco, edge: str) -> None:
    settings = device_settings_row(fake, edge_configuration_named(fake, edge))
    del settings["data"]["segments"][0]["segment"]


def make_vlan_unreadable(settings: Row) -> None:
    settings["data"]["lan"]["networks"][0]["dhcp"]["leaseTimeSeconds"] = "soon"


def make_port_unreadable(settings: Row) -> None:
    row_named(settings["data"]["routedInterfaces"], "GE3")["override"] = "bad"


def shorten_guest_lease(fake: FakeVco, configuration: int) -> None:
    settings = device_settings_row(fake, configuration)
    for network in settings["data"]["lan"]["networks"]:
        if network["name"] == "guest":
            network["dhcp"]["leaseTimeSeconds"] = 3600


def ids_of(root: Path) -> dict[ResourceKey, int]:
    return dict(stored(root).ids)


def edge_configuration(fake: FakeVco, state: Path, edge: ResourceKey) -> int:
    return fake.store.stacks[ids_of(state)[edge]].edge


def first_network(fake: FakeVco, configuration: int) -> Row:
    return device_settings_row(fake, configuration)["data"]["lan"]["networks"][0]


def name_a_rule_too_long(fake: FakeVco, configuration: int) -> None:
    firewall = fake.store.module_row(configuration, "firewall")
    firewall["data"]["segments"][0]["outbound"][0]["name"] = "r" * 1100


def network_named(fake: FakeVco, configuration: int, name: str) -> Row:
    networks = device_settings_row(fake, configuration)["data"]["lan"]["networks"]
    (row,) = (row for row in networks if row["name"] == name)
    return row


def edit_corp_address(fake: FakeVco, configuration: int, value: str) -> None:
    first_network(fake, configuration)["cidrIp"] = value


async def stopped_while_building_spoke(root: Path) -> tuple[FakeVco, int]:
    fake = FakeVco()
    assert not (await run(fake, DOCS, root, limit=11)).ok
    return fake, ids_of(root)[SPOKE]


async def built_then_edited(root: Path) -> tuple[FakeVco, int]:
    fake, made = await stopped_while_building_spoke(root)
    first_network(fake, made)["dhcp"]["leaseTimeSeconds"] = 3600
    report = await run(fake, DOCS, root)
    assert [g.key for g in report.guarded if g.needs is None] == [SPOKE]
    return fake, made


async def group_applied(tmp_path: Path) -> tuple[FakeVco, int]:
    fake = FakeVco()
    assert (await run(fake, GROUP_ONLY, tmp_path)).ok
    return fake, ids_of(tmp_path)[GROUP]


def with_group(docs: Documents, name: str, renamed_from: str | None) -> Documents:
    group = docs.address_groups[GROUP.name].model_copy(
        update={
            "name": name,
            "renamed_from": renamed_from,
            "prefixes": (IPv4Network("10.98.0.0/16"),),
        }
    )
    kept = {} if renamed_from == GROUP.name else docs.address_groups
    return replace(docs, address_groups={**kept, name: group})
