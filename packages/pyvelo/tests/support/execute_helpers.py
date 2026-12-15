from collections.abc import Awaitable, Callable
from dataclasses import replace
from pathlib import Path

from fake_vco import FakeVco
from lab_stages import snapshot
from pyvelo.config.defaults import with_defaults
from pyvelo.config.execute_record import Context
from pyvelo.config.identity import ids_by_name
from pyvelo.config.load import Documents
from pyvelo.config.model import AddressGroup, Edge, Profile
from pyvelo.config.observe import observe
from pyvelo.config.ownership import Kind
from pyvelo.config.read import observed_flat, read_snapshot
from pyvelo.config.schedule import schedule
from pyvelo.config.schedule_io import plan_from
from pyvelo.config.snapshot import Snapshot
from pyvelo.config.state import StateStore
from pyvelo.config.steps import Step
from schedule_documents import DOCS


def names_of(docs: Documents) -> dict[Kind, frozenset[str]]:
    names: dict[Kind, frozenset[str]] = {}
    for key, _ in docs.resources():
        names[key.kind] = names.get(key.kind, frozenset()) | {key.name}
    return names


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


def reader(
    fake: FakeVco, docs: Documents, store: StateStore
) -> Callable[[], Awaitable[Snapshot]]:
    client = fake.client()
    names = names_of(docs)

    async def reread() -> Snapshot:
        return await observe(
            client,
            enterprise=docs.target.enterprise,
            names=names,
            ids=store.load().ids,
        )

    return reread


async def record_all(fake: FakeVco, docs: Documents, store: StateStore) -> None:
    found = await reader(fake, docs, store)()
    for key, observation in read_snapshot(found).items():
        store.set_id(key, ids_by_name(key.kind, found)[key.name])
        store.write_resource(key, observed_flat(observation))


async def context_for(fake: FakeVco, docs: Documents, store: StateStore) -> Context:
    client = fake.client()
    reread = reader(fake, docs, store)

    found = await reread()
    seen = read_snapshot(found)
    state = store.load()
    planned = plan_from(docs, state.previous, seen, state.engine_created)
    observed = {key: observed_flat(o) for key, o in seen.items()}
    steps = schedule(planned, docs, seen).steps
    return Context(
        client=client,
        reread=reread,
        snapshot=found,
        desired=dict(with_defaults(docs, observed).resources()),
        plan=planned,
        previous=dict(state.previous),
        new=set(),
        version=lambda: "v",
        holds={key: o.held for key, o in seen.items() if o.held},
        scheduled=frozenset(s.resource for s in steps),
    )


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
