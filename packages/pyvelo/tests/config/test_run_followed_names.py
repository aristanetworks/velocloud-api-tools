from dataclasses import replace
from ipaddress import IPv4Network
from pathlib import Path
from typing import Final

import pytest
from execute_helpers import converged, rename_group, run, u1_applied, writes
from fake_vco import UPDATE, FakeVco
from pyvelo.config.compare import FieldOutcome
from pyvelo.config.load import Documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.state_folder import FolderStore
from schedule_documents import DOCS, GROUP_ONLY
from schedule_helpers import (
    GROUP,
    HUB,
    HUB_1,
    SPOKE,
    copy_hub_and_spokes,
    edit,
    load,
    renamed,
)

GROUP_X: Final = ResourceKey("AddressGroup", "ut1-dc-x")


def ids_of(root: Path) -> dict[ResourceKey, int]:
    return dict(FolderStore(root, "lab").load().ids)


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


async def test_referrers_of_objects_renamed_outside_read_no_drift_of_their_own(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ids = ids_of(state)
    fake.store.configurations[ids[SPOKE]]["name"] = "spoke-elsewhere"
    fake.store.edges[ids[HUB_1]]["name"] = "hub-elsewhere"
    await rename_group(fake, "group-elsewhere")
    sent = writes(fake)
    report = await run(fake, DOCS, state)
    assert report.plan is not None
    assert {
        c.key: [(change.path, change.outcome, change.observed) for change in c.changes]
        for c in report.plan.resources
        if c.changes
    } == {
        key: [(("name",), FieldOutcome.DRIFT, name)]
        for key, name in (
            (SPOKE, "spoke-elsewhere"),
            (HUB_1, "hub-elsewhere"),
            (GROUP, "group-elsewhere"),
        )
    }
    assert writes(fake) == sent


@pytest.mark.parametrize("pending", [False, True])
async def test_a_rename_outside_onto_a_name_the_files_give_another_resource_is_refused(
    tmp_path: Path, *, pending: bool
) -> None:
    fake, made = await group_applied(tmp_path)
    await rename_group(fake, GROUP_X.name)
    if pending:
        FolderStore(tmp_path, "lab").set_pending(GROUP_X)
    sent = writes(fake)
    report = await run(fake, with_group(GROUP_ONLY, GROUP_X.name, None), tmp_path)
    assert report.refused == (
        f"AddressGroup ut1-dc-x: the VCO shows AddressGroup ut1-dc-servers (ID {made})"
        " under this name; roll back its rename, or rename ut1-dc-x in the files"
    )
    assert writes(fake) == sent


async def test_two_recorded_objects_that_swap_names_outside_refuse_the_run(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ids = ids_of(state)
    hub, spoke = ids[HUB], ids[SPOKE]
    fake.store.configurations[hub]["name"] = SPOKE.name
    fake.store.configurations[spoke]["name"] = HUB.name
    sent = writes(fake)
    report = await run(fake, DOCS, state)
    assert report.refused is not None
    assert set(report.refused.splitlines()) == {
        f"Profile {key.name}: replaced outside the run: its ID line holds {own}, but"
        f" the VCO object with its name has ID {other}; restore the object or drop"
        " its line"
        for key, own, other in ((HUB, hub, spoke), (SPOKE, spoke, hub))
    }
    assert writes(fake) == sent


async def test_a_rename_outside_that_differs_from_the_files_rename_is_refused(
    tmp_path: Path,
) -> None:
    fake, _ = await group_applied(tmp_path)
    await rename_group(fake, "elsewhere")
    sent = writes(fake)
    report = await run(fake, with_group(GROUP_ONLY, GROUP_X.name, GROUP.name), tmp_path)
    assert report.refused == (
        "AddressGroup ut1-dc-servers: renamed to 'elsewhere' in the VCO and to"
        " 'ut1-dc-x' in the files; adopt or roll back first"
    )
    assert writes(fake) == sent


async def test_an_adopted_rename_converges_with_a_write_that_names_the_object(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    made = ids_of(state)[GROUP]
    await rename_group(fake, GROUP_X.name)
    files = copy_hub_and_spokes(tmp_path)
    renamed(files, GROUP, GROUP_X)
    edit(
        files,
        "profiles/ut1-spoke.yaml",
        "{address_group: ut1-dc-servers}\n        action: deny",
        "{address_group: ut1-dc-x}\n        action: allow",
    )
    docs, sent = load(files), len(writes(fake))
    report = await run(fake, docs, state)
    assert report.ok
    assert writes(fake)[sent:] == [UPDATE]
    after = ids_of(state)
    assert (GROUP in after, after[GROUP_X]) == (False, made)
    assert await converged(fake, docs, state)


async def test_a_new_resource_under_a_name_the_files_rename_away_is_refused(
    tmp_path: Path,
) -> None:
    fake, _ = await group_applied(tmp_path)
    docs = with_group(GROUP_ONLY, GROUP_X.name, GROUP.name)
    new = with_group(GROUP_ONLY, GROUP.name, None).address_groups
    again = replace(docs, address_groups={**docs.address_groups, **new})
    sent = writes(fake)
    report = await run(fake, again, tmp_path)
    assert report.refused == (
        "refused: AddressGroup ut1-dc-servers: exists in the VCO but was not created"
        " from these files; importing it is not supported yet"
    )
    assert writes(fake) == sent
