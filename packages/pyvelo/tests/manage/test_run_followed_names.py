from dataclasses import replace
from pathlib import Path

import pytest
from execute_helpers import (
    GROUP_X,
    converged,
    group_applied,
    ids_of,
    rename_group,
    run,
    u1_applied,
    with_group,
    writes,
)
from fake_vco import UPDATE
from fake_vco_ui import ui_rename_profile
from pyvelo.manage.compare import FieldOutcome
from pyvelo.manage.state_files import opened_store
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


async def test_referrers_of_objects_renamed_outside_read_no_drift_of_their_own(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ids = ids_of(state)
    ui_rename_profile(fake.store, ids[SPOKE], "spoke-elsewhere")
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
        with opened_store(tmp_path, "lab") as store:
            store.set_pending(GROUP_X)
    sent = writes(fake)
    report = await run(fake, with_group(GROUP_ONLY, GROUP_X.name, None), tmp_path)
    assert report.refused == (
        f"AddressGroup ut1-dc-x: the VCO shows AddressGroup ut1-dc-servers (ID {made})"
        " under this name; undo its rename in the VCO, or rename ut1-dc-x in the files"
    )
    assert writes(fake) == sent


async def test_two_recorded_objects_that_swap_names_outside_refuse_the_run(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ids = ids_of(state)
    hub, spoke = ids[HUB], ids[SPOKE]
    ui_rename_profile(fake.store, hub, SPOKE.name)
    ui_rename_profile(fake.store, spoke, HUB.name)
    sent = writes(fake)
    report = await run(fake, DOCS, state)
    assert report.refused is not None
    assert set(report.refused.splitlines()) == {
        f"Profile {key.name}: replaced outside the run: its ID line holds {own}, but"
        f" the VCO object with its name has ID {other}; restore the object, or"
        " take it out of the files and list it under stop_managing"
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
        " 'ut1-dc-x' in the files; to keep 'elsewhere', state it as name:"
        " elsewhere (keep renamed_from) in elsewhere.yaml, or in"
        " elsewhere-7b1b763e.yaml if another object has that file; to keep"
        " 'ut1-dc-x', rename it back to 'ut1-dc-servers' in the VCO"
    )
    assert writes(fake) == sent


async def test_keeping_the_vco_name_as_the_double_rename_refusal_advises_runs(
    tmp_path: Path,
) -> None:
    fake, _ = await group_applied(tmp_path)
    await rename_group(fake, "elsewhere")
    report = await run(fake, with_group(GROUP_ONLY, "elsewhere", GROUP.name), tmp_path)
    assert report.ok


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
