from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest
from execute_helpers import (
    built_then_edited,
    converged,
    device_settings_row,
    edit_corp_address,
    first_network,
    ids_of,
    run,
    shorten_guest_lease,
    stopped_while_building_spoke,
    store_text,
    u1_applied,
    writes,
)
from fake_vco import CLONE, UPDATE, FakeVco
from fake_vco_renames import RENAME_PROFILE
from fake_vco_ui import ui_rename_profile
from pyvelo.config.load import Documents
from pyvelo.config.model.common import NAME
from pyvelo.config.run import roll_back
from pyvelo.config.run_report import RunReport
from pyvelo.config.selection import Named, SelectionRefused
from pyvelo.config.state_folder import FolderStore
from schedule_documents import DOCS, retiring, with_guest_lease, with_profile
from schedule_helpers import HUB_1, SPOKE, SPOKE_2

ADDRESS: Final = ("vlans", "corp", "address")
SEGMENT: Final = "Global Segment"
GUEST_DHCP: Final = ("vlans", "guest", "dhcp")
LEASE_8: Final = with_profile(DOCS, with_guest_lease(DOCS.profiles[SPOKE.name], 12))


async def rolled(
    fake: FakeVco, docs: Documents, root: Path, *named: Named
) -> RunReport:
    return await roll_back(
        docs, fake.client(), root, named, commit="back", version=lambda: "v"
    )


async def test_rolling_back_drift_writes_the_files_value_back(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    stack = fake.store.stacks[ids_of(state)[SPOKE_2]][0]
    applied = first_network(fake, stack)["cidrIp"]
    edit_corp_address(fake, stack, "10.2.10.5")
    sent = len(writes(fake))
    report = await rolled(fake, DOCS, state, Named(SPOKE_2, ADDRESS))
    assert report.ok
    assert writes(fake)[sent:] == [UPDATE]
    assert first_network(fake, stack)["cidrIp"] == applied
    assert await converged(fake, DOCS, state)


async def test_rolling_back_a_conflict_applies_the_files_value(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    made = ids_of(state)[SPOKE]
    shorten_guest_lease(fake, made)
    assert not (await run(fake, LEASE_8, state)).ok
    sent = len(writes(fake))
    report = await rolled(fake, LEASE_8, state, Named(SPOKE, GUEST_DHCP))
    assert report.ok
    assert writes(fake)[sent:] == [UPDATE]
    (guest,) = (
        n
        for n in device_settings_row(fake, made)["data"]["lan"]["networks"]
        if n["name"] == "guest"
    )
    assert guest["dhcp"]["leaseTimeSeconds"] == 12 * 3600
    assert await converged(fake, LEASE_8, state)


async def test_rolling_back_a_rename_made_in_the_vco_renames_it_back_by_its_id(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ids = ids_of(state)
    ui_rename_profile(fake.store, ids[SPOKE], "spoke-elsewhere")
    sent, written = len(fake.calls), len(writes(fake))
    report = await rolled(fake, DOCS, state, Named(SPOKE, NAME))
    assert report.ok
    assert writes(fake)[written:] == [RENAME_PROFILE]
    (rename,) = (p for m, p in fake.calls[sent:] if m == RENAME_PROFILE)
    assert (rename["id"], rename["_update"]) == (ids[SPOKE], {"name": SPOKE.name})
    assert ids_of(state) == ids
    assert await converged(fake, DOCS, state)


async def test_rolling_back_a_retired_resource_changed_in_the_vco_deletes_it(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    made = ids_of(state)[SPOKE_2]
    edit_corp_address(fake, fake.store.stacks[made][0], "10.2.10.5")
    docs = retiring(DOCS, SPOKE_2)
    assert (await run(fake, docs, state)).refused is not None
    report = await rolled(fake, docs, state, Named(SPOKE_2))
    assert report.ok
    assert made not in fake.store.edges
    assert SPOKE_2 not in ids_of(state)
    assert await converged(fake, docs, state)


async def test_rolling_back_a_guarded_resource_builds_it_from_the_files(
    tmp_path: Path,
) -> None:
    fake, made = await built_then_edited(tmp_path)
    clones = fake.count(CLONE)
    report = await rolled(fake, DOCS, tmp_path, Named(SPOKE))
    assert report.ok
    assert report.guarded == ()
    assert fake.count(CLONE) == clones
    assert ids_of(tmp_path)[SPOKE] == made
    assert FolderStore(tmp_path, "lab").load().building == {}
    assert await converged(fake, DOCS, tmp_path)


def hub_as(docs: Documents, number: int) -> Documents:
    edge = docs.edges[HUB_1.name]
    segment = edge.segments[SEGMENT]
    assert segment.bgp is not None
    bgp = segment.bgp.model_copy(update={"local_as": number})
    segments = {**edge.segments, SEGMENT: segment.model_copy(update={"bgp": bgp})}
    edges = {**docs.edges, HUB_1.name: edge.model_copy(update={"segments": segments})}
    return replace(docs, edges=edges)


async def test_a_roll_back_of_a_guarded_resource_refused_by_a_conflict_writes_nothing(
    tmp_path: Path,
) -> None:
    fake, _ = await built_then_edited(tmp_path)
    stack = fake.store.stacks[ids_of(tmp_path)[HUB_1]][0]
    device_settings_row(fake, stack)["data"]["segments"][0]["bgp"]["ASN"] = "65001"
    before, sent = store_text(tmp_path), len(writes(fake))
    report = await rolled(fake, hub_as(DOCS, 65002), tmp_path, Named(SPOKE))
    assert report.refused is not None
    assert "all differ" in report.refused
    assert store_text(tmp_path) == before
    assert len(writes(fake)) == sent
    again = await run(fake, DOCS, tmp_path)
    assert [g.key for g in again.guarded if g.needs is None] == [SPOKE]


async def test_a_refused_selection_writes_nothing(tmp_path: Path) -> None:
    fake, made = await built_then_edited(tmp_path)
    before = FolderStore(tmp_path, "lab").load()
    with pytest.raises(SelectionRefused):
        _ = await rolled(fake, DOCS, tmp_path, Named(SPOKE_2, ADDRESS))
    assert FolderStore(tmp_path, "lab").load() == before
    assert ids_of(tmp_path)[SPOKE] == made


async def renamed_while_built(root: Path) -> tuple[FakeVco, int]:
    fake, made = await stopped_while_building_spoke(root)
    ui_rename_profile(fake.store, made, "spoke-elsewhere")
    return fake, made


async def test_rolling_back_a_resource_renamed_while_built_is_refused_for_now(
    tmp_path: Path,
) -> None:
    fake, _ = await renamed_while_built(tmp_path)
    before = FolderStore(tmp_path, "lab").load()
    with pytest.raises(SelectionRefused) as refused:
        _ = await rolled(fake, DOCS, tmp_path, Named(SPOKE))
    assert str(refused.value) == (
        "refused: Profile ut1-spoke: renamed outside the run to spoke-elsewhere while"
        " being built; rolling that back is not supported yet"
    )
    assert FolderStore(tmp_path, "lab").load() == before


@pytest.mark.xfail(
    strict=True,
    reason=(
        "deferred: rolling back a resource renamed outside while being"
        " built stays refused; it needs its own lifecycle rows"
    ),
)
async def test_rolling_back_a_resource_renamed_while_built_renames_it_back(
    tmp_path: Path,
) -> None:
    fake, made = await renamed_while_built(tmp_path)
    clones = fake.count(CLONE)
    report = await rolled(fake, DOCS, tmp_path, Named(SPOKE))
    assert report.ok
    assert fake.store.configurations[made]["name"] == SPOKE.name
    assert fake.count(CLONE) == clones
    assert await converged(fake, DOCS, tmp_path)
