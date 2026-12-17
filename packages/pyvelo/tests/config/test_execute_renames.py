from collections.abc import Iterator
from pathlib import Path
from typing import Final

import pytest
import yaml
from execute_helpers import converged, run, u1_applied, writes
from fake_vco import CLONE, ENABLE_BACKHAUL, ENABLE_HUB, MOVE, UPDATE, FakeVco
from fake_vco_renames import RENAME_EDGE, RENAME_PROFILE, UPDATE_GROUP
from pyvelo.config.flatten import Flat
from pyvelo.config.load import Documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.run_report import render_report
from pyvelo.config.state import State
from pyvelo.config.state_folder import FolderStore
from pyvelo.core.json import Json
from schedule_helpers import (
    GROUP,
    HUB_1,
    SPOKE,
    SPOKE_1,
    SPOKE_2,
    copy_hub_and_spokes,
    drop,
    edit,
    load,
    write,
)

SPOKE_X: Final = ResourceKey("Profile", "ut1-spoke-x")
CORE_1: Final = ResourceKey("Edge", "ut1-core-1")
GROUP_X: Final = ResourceKey("AddressGroup", "ut1-dc-x")
FOLDERS: Final = {
    "Profile": "profiles",
    "Edge": "edges",
    "AddressGroup": "objects/address-groups",
}


def renamed(files: Path, old: ResourceKey, new: ResourceKey) -> None:
    folder = FOLDERS[old.kind]
    text = (files / folder / f"{old.name}.yaml").read_text()
    named = f"name: {new.name}\nrenamed_from: {old.name}\n"
    write(
        files, f"{folder}/{new.name}.yaml", text.replace(f"name: {old.name}\n", named)
    )
    drop(files, f"{folder}/{old.name}.yaml")


def spoke_renamed(files: Path) -> Documents:
    renamed(files, SPOKE, SPOKE_X)
    for edge in (SPOKE_1, SPOKE_2):
        edit(
            files,
            f"edges/{edge.name}.yaml",
            "profile: ut1-spoke\n",
            "profile: ut1-spoke-x\n",
        )
    return load(files)


def stored(root: Path) -> State:
    return FolderStore(root, "lab").load()


def _strings(value: Json) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, list | dict):
        for item in value if isinstance(value, list) else value.values():
            yield from _strings(item)


def names_in(flat: Flat) -> set[str]:
    return {s for value in flat.leaves.values() for s in _strings(value)}


def last_module_written(fake: FakeVco) -> str:
    params = next(p for m, p in reversed(fake.calls) if m == UPDATE)
    number = params["id"]
    assert isinstance(number, int)
    return str(fake.store.rows[number]["name"])


async def test_renaming_a_profile_moves_no_edge(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    docs, sent = spoke_renamed(copy_hub_and_spokes(tmp_path)), len(writes(fake))
    report = await run(fake, docs, state)
    assert report.ok
    assert writes(fake)[sent:] == [RENAME_PROFILE]
    assert fake.count(MOVE) == 0
    after = stored(state)
    assert SPOKE not in after.ids
    assert SPOKE_X in after.ids
    for edge in (SPOKE_1, SPOKE_2):
        assert SPOKE_X.name in names_in(after.previous[edge])
        assert SPOKE.name not in names_in(after.previous[edge])
    assert "renamed Profile ut1-spoke to ut1-spoke-x\n" in render_report(report)
    assert await converged(fake, docs, state)


def hub_renamed(files: Path) -> Documents:
    renamed(files, HUB_1, CORE_1)
    edit(
        files,
        "profiles/ut1-spoke.yaml",
        "hubs: [ut1-hub-1]\n      backhaul: [ut1-hub-1]\n",
        "hubs: [ut1-core-1]\n      backhaul: [ut1-core-1]\n",
    )
    return load(files)


def listed_by_another_profile(fake: FakeVco) -> int:
    services = [o for o in fake.store.objects.values() if o["type"] == "edgeHub"]
    service = services[0]
    number = max(fake.store.objects) + 1
    configuration = max(fake.store.configurations) + 100
    fake.store.objects[number] = {
        **service,
        "id": number,
        "name": f"{HUB_1.name}_{configuration}_{number}_1",
        "configurationId": configuration,
    }
    return configuration


async def test_renaming_a_hub_repeats_no_role_call(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    docs, sent = hub_renamed(files), len(writes(fake))
    roles = [fake.count(m) for m in (ENABLE_HUB, ENABLE_BACKHAUL)]
    report = await run(fake, docs, state)
    assert report.ok
    assert writes(fake)[sent:] == [RENAME_EDGE]
    assert [fake.count(m) for m in (ENABLE_HUB, ENABLE_BACKHAUL)] == roles
    spoke = stored(state).previous[SPOKE]
    assert CORE_1.name in names_in(spoke)
    assert HUB_1.name not in names_in(spoke)
    assert await converged(fake, docs, state)
    configuration = listed_by_another_profile(fake)
    drop(files, f"edges/{CORE_1.name}.yaml")
    edit(
        files,
        "profiles/ut1-spoke.yaml",
        "hubs: [ut1-core-1]\n      backhaul: [ut1-core-1]\n",
        "hubs: []\n      backhaul: []\n",
    )
    target = yaml.safe_load((files / "target.yaml").read_text())
    write(
        files,
        "target.yaml",
        yaml.safe_dump(target | {"retire": {"edges": [CORE_1.name]}}),
    )
    sent = len(writes(fake))
    retired = await run(fake, load(files), state)
    assert retired.refused == (
        "step 2 (delete Edge ut1-core-1):"
        f" Edge ut1-core-1 is still used in the VCO by configuration {configuration},"
        " which these files do not manage"
    )
    assert len(writes(fake)) == sent


async def test_renaming_an_address_group_keeps_its_rules(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    renamed(files, GROUP, GROUP_X)
    edit(
        files,
        "profiles/ut1-spoke.yaml",
        "address_group: ut1-dc-servers}",
        "address_group: ut1-dc-x}",
    )
    docs, sent = load(files), len(writes(fake))
    report = await run(fake, docs, state)
    assert report.ok
    assert writes(fake)[sent:] == [UPDATE_GROUP]
    assert GROUP_X.name in names_in(stored(state).previous[SPOKE])
    assert await converged(fake, docs, state)


async def test_a_lost_rename_answer_is_finished_on_resume(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    docs, sent = spoke_renamed(copy_hub_and_spokes(tmp_path)), len(writes(fake))
    fake.lose_next(RENAME_PROFILE)
    first = await run(fake, docs, state)
    assert first.executed is not None
    assert first.executed.stop is not None
    assert "answer was lost" in first.executed.stop.reason
    resumed = await run(fake, docs, state)
    assert resumed.ok
    assert fake.count(RENAME_PROFILE) == 1
    assert writes(fake)[sent:] == [RENAME_PROFILE]
    after = stored(state)
    assert SPOKE_X in after.ids
    assert SPOKE not in after.ids
    for edge in (SPOKE_1, SPOKE_2):
        assert SPOKE_X.name in names_in(after.previous[edge])
        assert SPOKE.name not in names_in(after.previous[edge])
    assert "renamed Profile ut1-spoke to ut1-spoke-x\n" in render_report(resumed)
    assert await converged(fake, docs, state)


async def test_a_rename_the_vco_shows_is_recorded_when_the_run_refuses(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    docs, sent = spoke_renamed(files), len(writes(fake))
    fake.lose_next(RENAME_PROFILE)
    assert (await run(fake, docs, state)).executed is not None
    drop(files, f"edges/{SPOKE_2.name}.yaml")
    refused = await run(fake, load(files), state)
    assert refused.refused is not None
    assert writes(fake)[sent:] == [RENAME_PROFILE]
    after = stored(state)
    assert SPOKE_X in after.ids
    assert SPOKE not in after.ids
    assert SPOKE_X.name in names_in(after.previous[SPOKE_1])
    resumed = await run(fake, docs, state)
    assert resumed.ok
    assert writes(fake)[sent:] == [RENAME_PROFILE]
    assert await converged(fake, docs, state)


async def test_a_rename_not_reached_is_not_reported(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    docs = spoke_renamed(copy_hub_and_spokes(tmp_path))
    before = stored(state)
    report = await run(fake, docs, state, limit=0)
    assert report.executed is not None
    assert report.executed.done == 0
    assert "renamed Profile" not in render_report(report)
    assert fake.count(RENAME_PROFILE) == 0
    assert stored(state) == before


async def test_a_referrer_awaiting_its_own_rename_keeps_its_old_key(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    hub_renamed(files)
    docs = spoke_renamed(files)
    first = await run(fake, docs, state, limit=1)
    assert first.executed is not None
    assert first.executed.done == 1
    assert (fake.count(RENAME_EDGE), fake.count(RENAME_PROFILE)) == (1, 0)
    after = stored(state)
    assert {CORE_1, SPOKE} <= after.ids.keys()
    assert SPOKE_X not in after.ids
    assert SPOKE_X not in after.previous
    assert CORE_1.name in names_in(after.previous[SPOKE])
    assert "renamed Edge ut1-hub-1 to ut1-core-1\n" in render_report(first)
    assert "renamed Profile" not in render_report(first)
    assert (await run(fake, docs, state)).ok
    assert (fake.count(RENAME_EDGE), fake.count(RENAME_PROFILE)) == (1, 1)
    assert CORE_1.name in names_in(stored(state).previous[SPOKE_X])
    assert await converged(fake, docs, state)


async def test_a_rename_of_an_object_gone_from_the_vco_is_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    group = next(
        n
        for n, o in fake.store.objects.items()
        if o["type"] == "address_group" and o["name"] == GROUP.name
    )
    del fake.store.objects[group]
    files = copy_hub_and_spokes(tmp_path)
    renamed(files, GROUP, GROUP_X)
    edit(
        files,
        "profiles/ut1-spoke.yaml",
        "address_group: ut1-dc-servers}",
        "address_group: ut1-dc-x}",
    )
    sent = len(writes(fake))
    report = await run(fake, load(files), state)
    assert report.refused == (
        "renamed_from names AddressGroup ut1-dc-servers, which is gone from the VCO;"
        " restore it, or drop renamed_from to create ut1-dc-x"
    )
    assert len(writes(fake)) == sent


async def test_a_crash_after_the_store_rename_converges(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake, state = await u1_applied(tmp_path)
    docs, sent = spoke_renamed(copy_hub_and_spokes(tmp_path)), len(writes(fake))
    write_resource = FolderStore.write_resource

    def failing(store: FolderStore, key: ResourceKey, flat: Flat) -> None:
        if key == SPOKE_1:
            raise OSError("disk full")
        write_resource(store, key, flat)

    monkeypatch.setattr(FolderStore, "write_resource", failing)
    with pytest.raises(OSError, match="disk full"):
        _ = await run(fake, docs, state)
    monkeypatch.undo()
    assert SPOKE_X in stored(state).ids
    resumed = await run(fake, docs, state)
    assert resumed.ok
    assert resumed.schedule is not None
    assert resumed.schedule.steps == ()
    assert writes(fake)[sent:] == [RENAME_PROFILE]
    assert SPOKE_X.name in names_in(stored(state).previous[SPOKE_1])
    assert await converged(fake, docs, state)


async def test_renamed_from_left_in_the_files_converges(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    docs = spoke_renamed(copy_hub_and_spokes(tmp_path))
    assert (await run(fake, docs, state)).ok
    assert await converged(fake, docs, state)
    sent = len(writes(fake))
    third = await run(fake, docs, state)
    assert third.ok
    assert third.plan is not None
    assert third.plan.resources == ()
    assert len(writes(fake)) == sent
    assert (
        "renamed_from on Profile ut1-spoke-x is applied and can be removed\n"
        in render_report(third)
    )


async def test_a_rename_onto_a_taken_name_is_refused(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    docs = spoke_renamed(copy_hub_and_spokes(tmp_path))
    _ = fake.store.handle(CLONE, {"name": SPOKE_X.name})
    sent = len(writes(fake))
    report = await run(fake, docs, state)
    assert (
        report.refused
        == "Profile ut1-spoke-x already exists in the VCO under another ID"
    )
    assert len(writes(fake)) == sent
    assert SPOKE in stored(state).ids


async def test_a_rename_with_another_change_in_one_run(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(
        files,
        "profiles/ut1-spoke.yaml",
        "dhcp: {mode: server, lease: 4h}",
        "dhcp: {mode: server, lease: 8h}",
    )
    docs, sent = spoke_renamed(files), len(writes(fake))
    report = await run(fake, docs, state)
    assert report.ok
    assert writes(fake)[sent:] == [RENAME_PROFILE, UPDATE]
    assert last_module_written(fake) == "deviceSettings"
    assert await converged(fake, docs, state)
