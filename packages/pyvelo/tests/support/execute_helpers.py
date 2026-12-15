from collections.abc import Awaitable, Callable
from dataclasses import replace
from pathlib import Path

from fake_vco import FakeVco
from lab_stages import snapshot
from pyvelo.config import run
from pyvelo.config.execute_record import Context
from pyvelo.config.identity import ids_by_name
from pyvelo.config.load import Documents
from pyvelo.config.model import AddressGroup, Edge, Profile
from pyvelo.config.read import observed_flat, read_snapshot
from pyvelo.config.schedule import schedule
from pyvelo.config.schedule_io import plan_from
from pyvelo.config.snapshot import Snapshot
from pyvelo.config.state import StateStore
from pyvelo.config.steps import Step
from schedule_documents import DOCS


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
    return run.reader(fake.client(), docs, store)


async def record_all(fake: FakeVco, docs: Documents, store: StateStore) -> None:
    found = await reader(fake, docs, store)()
    for key, observation in read_snapshot(found).items():
        store.set_id(key, ids_by_name(key.kind, found)[key.name])
        store.write_resource(key, observed_flat(observation))


async def context_for(fake: FakeVco, docs: Documents, store: StateStore) -> Context:
    client = fake.client()
    reread = run.reader(client, docs, store)
    found = await reread()
    seen = read_snapshot(found)
    state = store.load()
    planned = plan_from(docs, state.previous, seen, state.engine_created)
    steps = schedule(planned, docs, seen).steps
    return run.context_of(
        client=client,
        reread=reread,
        snapshot=found,
        documents=docs,
        state=state,
        planned=planned,
        steps=steps,
        version=lambda: "v",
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
