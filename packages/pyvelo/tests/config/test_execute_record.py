from collections.abc import Mapping
from pathlib import Path
from typing import Final

from fake_vco import FakeVco
from lab_stages import snapshot
from pyvelo.config.execute_record import Context, record_step, record_unstepped
from pyvelo.config.flatten import FieldPath, Flat, flatten
from pyvelo.config.load import Documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.operations import DeleteAddressGroup
from pyvelo.config.read import Seen, observed_flat, read_snapshot
from pyvelo.config.schedule_io import plan_from
from pyvelo.config.snapshot import Snapshot
from pyvelo.config.state import Building, Sending, state_after, with_changes
from pyvelo.config.state_folder import FolderStore
from pyvelo.config.steps import Call, Write, steps_for
from schedule_documents import DEFAULTED, GROUP, SPOKE, with_guest_lease, with_profile

STAGE: Final = "17-spoke-edges"
LEASE: Final[FieldPath] = ("vlans", "guest", "dhcp", "lease")


def context_at(
    stage: str, docs: Documents, previous: Mapping[ResourceKey, Flat]
) -> tuple[Context, Seen]:
    found = snapshot(stage)
    seen = read_snapshot(found)

    async def reread() -> Snapshot:
        return found

    context = Context(
        client=FakeVco(stage).client(),
        reread=reread,
        snapshot=found,
        desired=docs,
        plan=plan_from(docs, previous, seen, tuple(seen)),
        previous=dict(previous),
        new=set(),
        version=lambda: "v",
    )
    return context, seen


def recorded(seen: Seen) -> dict[ResourceKey, Flat]:
    return {key: observed_flat(o) for key, o in seen.items()}


def files(root: Path) -> list[str]:
    return sorted(str(p.relative_to(root)) for p in root.rglob("*.yaml"))


def test_a_new_resource_gets_its_building_reading_until_its_last_step(
    tmp_path: Path,
) -> None:
    seen = read_snapshot(snapshot("07-spoke-profile-created"))
    previous = {k: v for k, v in recorded(seen).items() if k != SPOKE}
    context, seen = context_at("07-spoke-profile-created", DEFAULTED, previous)
    store = FolderStore(tmp_path, "lab")
    store.write_building(SPOKE, Building({}, Sending(frozenset({("vlans",)}), {})))
    creation = Write(SPOKE, "firewall", (), "build", creation=True)
    record_step(creation, last=False, context=context, store=store, observations=seen)
    state = store.load()
    assert state.building == {SPOKE: Building(observed_flat(seen[SPOKE]).leaves)}
    assert SPOKE not in state.previous

    final = Write(SPOKE, "firewall", (), "build")
    record_step(final, last=True, context=context, store=store, observations=seen)
    state = store.load()
    wanted = flatten(DEFAULTED.profiles["ut1-spoke"])
    assert state.previous[SPOKE] == state_after(None, wanted, ())
    assert state.building == {}
    assert files(tmp_path) == ["lab/resources/profiles/ut1-spoke.yaml"]


def test_a_recorded_resource_gets_previous_with_the_steps_changes(
    tmp_path: Path,
) -> None:
    docs = with_profile(DEFAULTED, with_guest_lease(DEFAULTED.profiles["ut1-spoke"], 8))
    seen = read_snapshot(snapshot(STAGE))
    previous = recorded(seen)
    context, seen = context_at(STAGE, docs, previous)
    comparison = next(c for c in context.plan.resources if c.key == SPOKE)
    steps = steps_for(comparison, docs.profiles["ut1-spoke"], seen[SPOKE])
    write = next(s for s in steps.build if isinstance(s, Write))
    assert write.source == "deviceSettings"
    assert LEASE in {c.path for c in write.changes}
    store = FolderStore(tmp_path, "lab")

    record_step(write, last=False, context=context, store=store, observations=seen)
    assert store.load().previous[SPOKE] == with_changes(previous[SPOKE], write.changes)

    record_step(write, last=True, context=context, store=store, observations=seen)
    assert store.load().previous[SPOKE].leaves[LEASE] == "8h"
    assert store.load().building == {}


def test_a_verified_delete_drops_its_lines(tmp_path: Path) -> None:
    seen = read_snapshot(snapshot(STAGE))
    context, seen = context_at(STAGE, DEFAULTED, recorded(seen))
    store = FolderStore(tmp_path, "lab")
    store.set_id(GROUP, 90001)
    store.set_id(SPOKE, 11871)
    store.write_resource(GROUP, context.previous[GROUP])
    store.write_building(GROUP, Building({("name",): "ut1-dc-servers"}))
    delete = Call(DeleteAddressGroup(GROUP))
    record_step(delete, last=True, context=context, store=store, observations=seen)
    state = store.load()
    assert state.ids == {SPOKE: 11871}
    assert GROUP not in state.previous
    assert GROUP not in context.previous
    assert files(tmp_path) == ["lab/ids.yaml"]


def test_a_converged_resource_without_steps_is_recorded(tmp_path: Path) -> None:
    seen = read_snapshot(snapshot(STAGE))
    assert flatten(DEFAULTED.profiles["ut1-spoke"]).leaves[LEASE] == "4h"
    assert observed_flat(seen[SPOKE]).leaves[LEASE] == "4h"
    previous = recorded(seen)
    stale = Flat({**previous[SPOKE].leaves, LEASE: "8h"}, frozenset())
    context, seen = context_at(STAGE, DEFAULTED, {**previous, SPOKE: stale})

    record_unstepped(context, FolderStore(tmp_path / "stepped", "lab"), {SPOKE})
    assert files(tmp_path / "stepped") == []

    store = FolderStore(tmp_path, "lab")
    record_unstepped(context, store, ())
    assert store.load().previous == {SPOKE: previous[SPOKE]}
