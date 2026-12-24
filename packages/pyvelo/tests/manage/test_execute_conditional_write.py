import copy
from pathlib import Path
from typing import Any, Final

import pytest
from execute_helpers import (
    LEASE_8,
    READ,
    U1,
    converged,
    device_settings_row,
    edge_configuration,
    ids_of,
    record_all,
    run,
    sent_since,
    stopped_while_building_spoke,
)
from fake_vco import UPDATE, FakeVco
from fake_vco_seed import Row
from lab_stages import SPOKE_EDGES_STAGE
from pyvelo.core.json import Json
from pyvelo.manage.bindings.module_writes import refs_to_send
from pyvelo.manage.load import Documents
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.snapshot import Module
from pyvelo.manage.state_folder import FolderStore
from schedule_documents import DOCS, with_edge, with_new_neighbor, with_profile
from schedule_helpers import HUB_1, SPOKE

SKIPPED: Final = (
    "device settings of Profile ut1-spoke changed outside the run as it was written;"
    " the VCO skipped the data"
)
EDGES_MAY_DIFFER: Final = "; edges on the profile may have changed all the same"
REFUSED: Final = (
    "the VCO refused the write: device settings of Profile ut1-spoke changed outside"
    " the run since it was read; nothing stored"
)


def without_firewall_rules(docs: Documents) -> Documents:
    spoke = docs.profiles[SPOKE.name]
    segment = spoke.segments[GLOBAL_SEGMENT].model_copy(update={"firewall": ()})
    segments = {**spoke.segments, GLOBAL_SEGMENT: segment}
    return with_profile(docs, spoke.model_copy(update={"segments": segments}))


async def seeded(root: Path) -> tuple[FakeVco, Row]:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    await record_all(fake, U1, FolderStore(root, U1.target.name))
    return fake, device_settings_row(fake, ids_of(root)[SPOKE])


def wss_rule(kind: str) -> Json:
    return {"action": {"edge2CloudRouteAction": {"routeCfg": {"type": kind}}}}


def segment(section: str, field: str, rows: list[Json]) -> dict[str, Json]:
    return {"segments": [{}, {section: {field: rows}}]}


def outside_edit(row: Row) -> None:
    row["data"]["outside"] = True


def edit_before_write(fake: FakeVco, row: Row) -> None:
    fake.edit_before_next(
        UPDATE, lambda: fake.store.other_writer(row["id"], outside_edit)
    )


def updates(fake: FakeVco, since: int = 0) -> list[dict[str, Any]]:
    return [params for method, params in sent_since(fake, since) if method == UPDATE]


async def test_a_write_sends_the_version_read_and_leaves_out_unchanged_refs(
    tmp_path: Path,
) -> None:
    fake, row = await seeded(tmp_path)
    version = row["version"]
    refs = row["refs"]
    assert (await run(fake, LEASE_8, tmp_path)).ok
    (sent,) = updates(fake)
    assert (sent["id"], sent["version"]) == (row["id"], version)
    assert "refs" not in sent["_update"]
    assert fake.store.rows[row["id"]]["refs"] == refs


async def test_a_write_that_drops_the_last_ref_sends_empty_refs(tmp_path: Path) -> None:
    fake, _ = await seeded(tmp_path)
    row = fake.store.module_row(ids_of(tmp_path)[SPOKE], "firewall")
    assert row["refs"]
    assert (await run(fake, without_firewall_rules(U1), tmp_path)).ok
    (sent,) = updates(fake)
    assert sent["_update"]["refs"] == {}
    assert not fake.store.rows[row["id"]].get("refs")


@pytest.mark.parametrize(
    ("ref", "sends"),
    [("deviceSettings:css:site", True), ("deviceSettings:vnfs:edge", False)],
)
async def test_unchanged_refs_are_sent_where_the_vco_would_rebuild_them(
    ref: str, *, sends: bool, tmp_path: Path
) -> None:
    fake, row = await seeded(tmp_path)
    held = row["refs"]["deviceSettings:segment"]
    row["refs"][ref] = {**held, "id": 990_001, "ref": ref}
    refs = copy.deepcopy(row["refs"])
    assert (await run(fake, LEASE_8, tmp_path)).ok
    (sent,) = updates(fake)
    assert sent["_update"].get("refs") == (refs if sends else None)


REFS: Final[dict[str, Json]] = {"deviceSettings:segment": {"id": 1}}


@pytest.mark.parametrize(
    ("source", "data", "sends"),
    [
        ("deviceSettings", segment("css", "sites", []), False),
        ("deviceSettings", segment("css", "sites", [{}, {"a": 1}]), True),
        ("deviceSettings", segment("handOffGateways", "gatewayList", [{"a": 1}]), True),
        (
            "deviceSettings",
            segment("handOffControllers", "gatewayList", [{"a": 1}]),
            True,
        ),
        ("deviceSettings", segment("edgeDirect", "providers", [{"a": 1}]), True),
        ("deviceSettings", {"vnfs": {"securityVnf": {"vms": []}}}, True),
        ("deviceSettings", {"vnfs": {"edge": {"logicalId": "e"}}}, False),
        ("deviceSettings", {"zscaler": {"config": {"enabled": True}}}, True),
        ("deviceSettings", {"zscaler": {"config": {"enabled": False}}}, False),
        ("deviceSettings", {"zscaler": {"deployment": {"location": {"a": 1}}}}, True),
        ("QOS", {"segments": [{"rules": [wss_rule("wssIntegration")]}]}, True),
        ("QOS", {"segments": [{"rules": [wss_rule("edgeHub")]}]}, False),
        ("firewall", {"zscaler": {"config": {"enabled": True}}}, False),
    ],
)
def test_unchanged_refs_are_sent_with_settings_the_vco_makes_rows_from(
    source: Module, data: dict[str, Json], *, sends: bool
) -> None:
    assert refs_to_send(source, data, REFS, dict(REFS)) == (REFS if sends else None)


def test_unchanged_refs_are_sent_for_a_policy_holding_a_wss_row() -> None:
    refs: dict[str, Json] = {"deviceSettings:wssIntegration": {"id": 1}}
    assert refs_to_send("QOS", {}, refs, dict(refs)) == refs
    assert refs_to_send("firewall", {}, refs, dict(refs)) is None


async def test_a_whole_build_passes_a_vco_that_refuses_stale_versions(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    fake.store.conditional_check = True
    assert (await run(fake, DOCS, tmp_path)).ok
    assert all(sent["version"] for sent in updates(fake))
    assert await converged(fake, DOCS, tmp_path)


async def test_a_build_goes_on_after_a_skipped_write(tmp_path: Path) -> None:
    fake, made = await stopped_while_building_spoke(tmp_path)
    row = device_settings_row(fake, made)
    edit_before_write(fake, row)
    stopped = (await run(fake, DOCS, tmp_path)).executed
    assert stopped is not None
    assert stopped.stop is not None
    assert "the VCO skipped the data" in stopped.stop.reason
    assert await converged_after_one_run(fake, DOCS, tmp_path)


async def test_a_skip_is_reported_when_the_reread_after_it_fails(
    tmp_path: Path,
) -> None:
    fake, row = await seeded(tmp_path)

    def edit_and_fail() -> None:
        fake.store.other_writer(row["id"], outside_edit)
        fake.fail_next(READ)

    fake.edit_before_next(UPDATE, edit_and_fail)
    executed = (await run(fake, LEASE_8, tmp_path)).executed
    assert executed is not None
    assert executed.stop is not None
    assert executed.sent == 1
    assert executed.stop.reason.startswith(SKIPPED + EDGES_MAY_DIFFER)
    assert "the re-read after it failed" in executed.stop.reason


async def test_a_skipped_write_stops_the_run_and_keeps_the_outside_edit(
    tmp_path: Path,
) -> None:
    fake, row = await seeded(tmp_path)
    edit_before_write(fake, row)
    report = await run(fake, LEASE_8, tmp_path)
    assert report.executed is not None
    assert report.executed.stop is not None
    assert (report.executed.done, report.executed.sent) == (0, 1)
    assert report.executed.stop.reason == (
        SKIPPED + EDGES_MAY_DIFFER + "; now read differently: ut1-spoke-1, ut1-spoke-2"
    )
    assert fake.store.rows[row["id"]]["data"]["outside"] is True
    assert await converged_after_one_run(fake, LEASE_8, tmp_path)


async def converged_after_one_run(fake: FakeVco, docs: Documents, root: Path) -> bool:
    assert (await run(fake, docs, root)).ok
    return await converged(fake, docs, root)


async def test_a_refused_write_stops_the_run_with_nothing_stored(
    tmp_path: Path,
) -> None:
    fake, row = await seeded(tmp_path)
    fake.store.conditional_check = True
    edit_before_write(fake, row)
    report = await run(fake, LEASE_8, tmp_path)
    assert report.executed is not None
    assert report.executed.stop is not None
    assert (report.executed.done, report.executed.sent) == (0, 0)
    assert report.executed.stop.reason == REFUSED
    assert await converged_after_one_run(fake, LEASE_8, tmp_path)


async def test_a_skipped_write_that_sent_refs_says_they_are_stored(
    tmp_path: Path,
) -> None:
    fake, _ = await seeded(tmp_path)
    profile = ids_of(tmp_path)[SPOKE]
    firewall = fake.store.module_row(profile, "firewall")
    edit_before_write(fake, firewall)
    executed = (await run(fake, without_firewall_rules(U1), tmp_path)).executed
    assert executed is not None
    assert executed.stop is not None
    assert "the VCO skipped the data but stored the refs sent;" in executed.stop.reason


async def test_a_skipped_edge_write_says_nothing_of_other_edges(
    tmp_path: Path,
) -> None:
    fake, _ = await seeded(tmp_path)
    hub = U1.edges[HUB_1.name]
    configuration = edge_configuration(fake, tmp_path, HUB_1)
    edit_before_write(fake, device_settings_row(fake, configuration))
    docs = with_edge(U1, with_new_neighbor(hub))
    executed = (await run(fake, docs, tmp_path)).executed
    assert executed is not None
    assert executed.stop is not None
    assert executed.stop.reason == (
        "device settings of Edge ut1-hub-1 changed outside the run as it was written;"
        " the VCO skipped the data but stored the refs sent"
    )


async def test_a_module_read_with_no_version_is_not_written(tmp_path: Path) -> None:
    fake, row = await seeded(tmp_path)
    del row["version"]
    executed = (await run(fake, LEASE_8, tmp_path)).executed
    assert executed is not None
    assert executed.stop is not None
    assert "device settings was read with no version" in executed.stop.reason
    assert not updates(fake)
