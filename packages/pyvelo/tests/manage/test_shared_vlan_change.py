import pickle
import shutil
from collections.abc import Callable, Iterator
from functools import partial
from itertools import count
from pathlib import Path
from typing import Final

import pytest
import vlan_override_helpers
from execute_helpers import (
    configuration_named,
    converged,
    device_settings_row,
    edge_configuration,
    run,
    store_text,
    u1_applied,
    writes,
)
from fake_vco import UPDATE, FakeVco, held
from fake_vco_behaviours import Row
from pyvelo.manage import state_files
from pyvelo.manage.durable_folders import write_file
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.plan_run import Planned, plan_unwritten
from pyvelo.manage.run_report import render_report
from schedule_edits import (
    FIXED_ROW,
    PER_EDGE,
    SHARED,
    SPOKE_EDGE_FILES,
    SPOKE_FILE,
    add_spoke_b,
    fixed,
    give_fixed_ip,
    move_spoke_1,
    remove_guest_addresses,
    share_guest,
    take_over_guest,
    trade_guest_and_voice,
    trade_vlans,
)
from schedule_helpers import (
    SPOKE,
    SPOKE_1,
    SPOKE_2,
    copy_hub_and_spokes,
    edit,
    load,
    renamed,
    write,
)
from state_helpers import stored
from vlan_override_helpers import (
    GUEST,
    add_beside_voice,
    add_branch_segment,
    in_the_vco,
    spoke_2_networks,
    spoke_2_vlan,
)

SPOKE_B_FILE: Final = "profiles/ut1-spoke-b.yaml"
SPOKE_2_FILE: Final = SPOKE_EDGE_FILES[1]
KEYS: Final = ("cidrIp", "bindEdgeAddress", "fixedIp")


def share_guest_in_the_ui(fake: FakeVco, state: Path) -> None:
    profile = held(fake, configuration_named(fake, SPOKE.name))["data"]
    shared = {"cidrIp": "172.16.20.1", "cidrPrefix": 24, "netmask": "255.255.255.0"}
    (row,) = (r for r in profile["lan"]["networks"] if r["vlanId"] == 20)
    row.update(shared, bindEdgeAddress=True)
    for edge in (SPOKE_1, SPOKE_2):
        lan = held(fake, edge_configuration(fake, state, edge))["data"]["lan"]
        (row,) = (r for r in lan["networks"] if r["vlanId"] == 20)
        row.update(shared)


def shown(row: Row) -> list[object]:
    return [row.get(key) for key in KEYS]


async def applied(root: Path, *fixed_on: int) -> tuple[FakeVco, Path, Path]:
    given = (partial(give_fixed_ip, octet=octet) for octet in fixed_on)
    return await vlan_override_helpers.applied(root, *given)


@pytest.mark.parametrize("with_fixed", [False, True])
async def test_a_per_edge_vlan_is_made_shared_in_one_run(
    tmp_path: Path, *, with_fixed: bool
) -> None:
    fake, state, files = await applied(tmp_path, *([20] if with_fixed else []))
    if with_fixed:
        edit(files, SPOKE_2_FILE, f", {fixed('10.2.20.9')}", "")
    remove_guest_addresses(files, *SPOKE_EDGE_FILES)
    share_guest(files)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert writes(fake, since) == [UPDATE] * (2 if with_fixed else 1)
    assert shown(spoke_2_vlan(fake, state, 20)) == ["172.16.20.1", with_fixed, []]
    assert await converged(fake, load(files), state)


async def test_a_per_edge_and_a_shared_vlan_trade_names_and_settings_in_one_run(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path, 20)
    trade_guest_and_voice(files)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert {r["name"]: shown(r) for r in spoke_2_networks(fake, state)} == {
        "corp": ["10.2.10.1", False, []],
        "voice": ["172.16.30.1", True, []],
        "guest": ["10.2.20.1", False, [FIXED_ROW]],
    }
    assert await converged(fake, load(files), state)


@pytest.mark.parametrize("change", ["share", "trade"])
@pytest.mark.parametrize("limit", [1, 2])
async def test_a_run_that_stopped_during_the_change_is_finished_by_the_next(
    tmp_path: Path, change: str, limit: int
) -> None:
    fake, state, files = await applied(tmp_path, 20)
    if change == "share":
        edit(files, SPOKE_2_FILE, f", {fixed('10.2.20.9')}", "")
        remove_guest_addresses(files, *SPOKE_EDGE_FILES)
        share_guest(files)
    else:
        trade_guest_and_voice(files)
    assert not (await run(fake, load(files), state, limit=limit)).ok
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert await converged(fake, load(files), state)
    edit(files, SPOKE_2_FILE, "10.2.10.1/24", "10.2.11.1/24")
    assert (await run(fake, load(files), state)).ok
    row = spoke_2_vlan(fake, state, 20)
    assert shown(row) == [f"172.16.{20 if change == 'share' else 30}.1", True, []]


def entries(state: Path) -> set[ResourceKey]:
    return set(stored(state).building)


async def lost_trade(
    root: Path, *more: Callable[[Path], None]
) -> tuple[FakeVco, Path, Path]:
    fake, state, files = await applied(root, 20)
    trade_guest_and_voice(files)
    for change in more:
        change(files)
    await answer_lost(fake, files, state)
    return fake, state, files


async def answer_lost(fake: FakeVco, files: Path, state: Path) -> None:
    fake.lose_next(UPDATE)
    report = await run(fake, load(files), state)
    assert report.executed is not None
    assert report.executed.stop is not None
    assert report.executed.stop.step == 1


async def finished(fake: FakeVco, files: Path, state: Path) -> None:
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert entries(state) == set()
    assert await converged(fake, load(files), state)


def rename_spoke_2(files: Path) -> None:
    renamed(files, SPOKE_2, ResourceKey("Edge", "ut1-spoke-9"))


@pytest.mark.parametrize("more", [(), (rename_spoke_2,)], ids=["", "edge renamed"])
async def test_a_profile_write_whose_answer_is_lost_is_finished_by_the_next_run(
    tmp_path: Path, more: tuple[Callable[[Path], None], ...]
) -> None:
    fake, state, files = await lost_trade(tmp_path, *more)
    assert entries(state) == {SPOKE_1, SPOKE_2}
    await finished(fake, files, state)


async def test_what_a_profile_write_did_to_an_edge_still_to_rename_is_recorded(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path, 20)
    trade_guest_and_voice(files)
    rename_spoke_2(files)
    assert not (await run(fake, load(files), state, limit=1)).ok
    assert entries(state) == set()
    leaves = stored(state).previous[SPOKE_2].leaves
    assert leaves["vlans", "30", "address"] == "172.16.30.1/24"
    assert ("vlans", "20", "address") not in leaves
    await finished(fake, files, state)


async def test_an_edge_changed_by_hand_after_a_lost_answer_is_a_conflict(
    tmp_path: Path,
) -> None:
    fake, state, files = await lost_trade(tmp_path)
    spoke_2_vlan(fake, state, 30)["cidrIp"] = "10.9.9.1"
    assert await refused(fake, files, state) == (
        "refused: Edge ut1-spoke-2 vlans.30.address: last applied, files and VCO all"
        " differ\nrefused: Edge ut1-spoke-2 vlans.30.fixed: last applied, files and VCO"
        " all differ"
    )


def turn_advertise_on(fake: FakeVco, state: Path) -> None:
    def change(rows: list[Row]) -> None:
        (row,) = (r for r in rows if r["vlanId"] == 20)
        row["advertise"] = not row["advertise"]

    in_the_vco(fake, state, change)


@pytest.mark.parametrize("profile_changed", ["", "before", "after"])
@pytest.mark.parametrize("answered", [True, False])
async def test_a_change_by_hand_is_not_taken_for_a_profile_write_that_never_landed(
    tmp_path: Path, *, answered: bool, profile_changed: str
) -> None:
    fake, state, files = await applied(tmp_path, 20)
    if profile_changed == "before":
        turn_advertise_on(fake, state)
    before = {f: (files / f).read_text() for f in (SPOKE_FILE, SPOKE_2_FILE)}
    edit(files, SPOKE_2_FILE, f", {fixed('10.2.20.9')}", "")
    edit(files, SPOKE_FILE, PER_EDGE, PER_EDGE.replace("server, lease: 4h", "'off'"))
    unwritten = pickle.dumps(fake)
    if answered:
        fake.fail_next(UPDATE)
        assert not (await run(fake, load(files), state)).ok
    else:
        await answer_lost(fake, files, state)
    assert entries(state) == (set() if answered else {SPOKE_2})
    fake = pickle.loads(unwritten)
    if profile_changed == "after":
        turn_advertise_on(fake, state)
    spoke_2_vlan(fake, state, 20)["fixedIp"] = []
    for file, text in before.items():
        _ = (files / file).write_text(text)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert not report.ok
    assert "vlans.20.fixed (device settings): last applied and files" in (
        render_report(report)
    )
    assert writes(fake, since) == []


async def skipped_trade(root: Path) -> tuple[FakeVco, Path, Path]:
    fake, state, files = await applied(root, 20)
    trade_guest_and_voice(files)
    row = device_settings_row(fake, configuration_named(fake, SPOKE.name))
    fake.edit_before_next(
        UPDATE, lambda: fake.store.other_writer(row["id"], lambda _: None)
    )
    report = await run(fake, load(files), state)
    assert report.executed is not None
    assert report.executed.stop is not None
    assert "the VCO skipped the data" in report.executed.stop.reason
    assert entries(state) == {SPOKE_1, SPOKE_2}
    return fake, state, files


async def test_edges_changed_by_a_skipped_profile_write_are_finished(
    tmp_path: Path,
) -> None:
    fake, state, files = await skipped_trade(tmp_path)
    assert not (await run(fake, load(files), state)).ok
    assert entries(state) == set()
    await finished(fake, files, state)


async def test_a_refused_profile_write_leaves_what_an_earlier_one_did_to_record(
    tmp_path: Path,
) -> None:
    fake, state, files = await skipped_trade(tmp_path)
    before = stored(state).building
    fake.fail_next(UPDATE)
    assert not (await run(fake, load(files), state)).ok
    assert stored(state).building == before
    assert not (await run(fake, load(files), state)).ok
    await finished(fake, files, state)


@pytest.mark.parametrize(
    ("unread", "limit"), [(SPOKE_2, 0), (SPOKE_2, None), (SPOKE, 0)]
)
async def test_an_edge_waits_for_a_reading_after_a_lost_answer(
    tmp_path: Path, unread: ResourceKey, limit: int | None
) -> None:
    fake, state, files = await lost_trade(tmp_path)
    if unread == SPOKE_2:
        row = spoke_2_vlan(fake, state, 30)
    else:
        profile = device_settings_row(fake, configuration_named(fake, SPOKE.name))
        row = profile["data"]["lan"]["networks"][0]
    was = row["segmentId"]
    row["segmentId"] = 77
    _ = await run(fake, load(files), state, limit=limit)
    assert SPOKE_2 in entries(state)
    row["segmentId"] = was
    await finished(fake, files, state)


class Killed(BaseException):
    pass


async def test_a_run_killed_at_any_saved_file_is_finished_by_the_next(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake, state, files = await applied(tmp_path, 20)
    trade_guest_and_voice(files)
    saved, save = pickle.dumps(fake), write_file
    for before in count():
        fake = pickle.loads(saved)
        root = shutil.copytree(state, tmp_path / f"state-{before}")
        left = iter(range(before))

        def save_or_die(path: Path, text: str, left: Iterator[int] = left) -> None:
            if next(left, None) is None:
                raise Killed
            save(path, text)

        with monkeypatch.context() as patch:
            patch.setattr(state_files, "write_file", save_or_die)
            try:
                _ = await run(fake, load(files), root)
            except Killed:
                killed = True
            else:
                killed = False
        await finished(fake, files, root)
        if not killed:
            assert before > len(SPOKE_EDGE_FILES)
            return


@pytest.mark.parametrize("stale", [False, True])
async def test_a_profile_write_the_vco_refuses_leaves_the_state_as_it_was(
    tmp_path: Path, *, stale: bool
) -> None:
    fake, state, files = await applied(tmp_path, 20)
    trade_guest_and_voice(files)
    before = store_text(state)
    if stale:
        fake.store.conditional_check = True
        settings = device_settings_row(fake, configuration_named(fake, SPOKE.name))
        fake.edit_before_next(UPDATE, lambda: settings.update(version="other"))
    else:
        fake.fail_next(UPDATE)
    report = await run(fake, load(files), state)
    assert report.executed is not None
    assert report.executed.sent == 0
    assert report.executed.stop is not None
    assert store_text(state) == before
    await finished(fake, files, state)


async def test_a_profile_write_that_changes_no_vlan_of_an_edge_stores_nothing_for_it(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path, 20)
    edit(files, SPOKE_FILE, "172.16.30.1/24", "172.16.31.1/24")
    before = store_text(state)
    await answer_lost(fake, files, state)
    assert store_text(state) == before
    await finished(fake, files, state)


@pytest.mark.parametrize("profile", [SPOKE_FILE, SPOKE_B_FILE])
async def test_an_edge_is_recorded_by_the_profile_the_vco_has_it_on(
    tmp_path: Path, profile: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    add_spoke_b(files)
    assert (await run(fake, load(files), state)).ok
    trade_vlans(files, 20, 30, profile)
    on_it = SPOKE_EDGE_FILES[1 if profile == SPOKE_FILE else 0]
    trade_vlans(files, 20, 30, on_it)
    move_spoke_1(files)
    await answer_lost(fake, files, state)
    assert entries(state) == ({SPOKE_1, SPOKE_2} if profile == SPOKE_FILE else set())
    await finished(fake, files, state)


async def test_the_building_file_of_an_unfinished_edge_is_left_alone(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path)
    text = (files / SPOKE_2_FILE).read_text()
    new = ResourceKey("Edge", "ut1-spoke-3")
    text = text.replace(SPOKE_2.name, new.name).replace("10.2.", "10.3.")
    write(files, f"edges/{new.name}.yaml", text)
    assert not (await run(fake, load(files), state, limit=1)).ok
    building = stored(state).building
    assert building.keys() == {new}
    trade_vlans(files, 20, 30, SPOKE_FILE, *SPOKE_EDGE_FILES, f"edges/{new.name}.yaml")
    await answer_lost(fake, files, state)
    after = stored(state).building
    assert after.keys() == {new, SPOKE_1, SPOKE_2}
    assert after[new] == building[new]


async def test_a_plan_after_a_lost_answer_shows_the_rest_and_saves_nothing(
    tmp_path: Path,
) -> None:
    fake, state, files = await lost_trade(tmp_path)
    before = store_text(state)
    planned = await plan_unwritten(load(files), fake.client(), stored(state))
    assert isinstance(planned, Planned)
    assert {step.resource for step in planned.scheduled.steps} == {SPOKE_1, SPOKE_2}
    assert store_text(state) == before


async def test_a_shared_vlan_is_made_per_edge_in_one_run(tmp_path: Path) -> None:
    fake, state, files = await applied(tmp_path)
    before = {
        name: (files / name).read_text() for name in (SPOKE_FILE, *SPOKE_EDGE_FILES)
    }
    remove_guest_addresses(files, *SPOKE_EDGE_FILES)
    share_guest(files)
    assert (await run(fake, load(files), state)).ok
    for name, text in before.items():
        _ = (files / name).write_text(text)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert shown(spoke_2_vlan(fake, state, 20)) == ["10.2.20.1", False, []]
    assert await converged(fake, load(files), state)


async def test_a_shared_vlan_is_taken_over_in_the_run_that_makes_it_per_edge(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path)
    remove_guest_addresses(files, *SPOKE_EDGE_FILES)
    share_guest(files)
    assert (await run(fake, load(files), state)).ok
    edit(files, SPOKE_FILE, SHARED, PER_EDGE)
    row = "  20: {address: 10.1.20.1/24}\n"
    edit(files, SPOKE_EDGE_FILES[0], "vlans:\n", f"vlans:\n{row}")
    take_over_guest(files)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    row_after = spoke_2_vlan(fake, state, 20)
    assert (row_after["cidrIp"], row_after["override"]) == ("10.2.20.1", True)
    assert await converged(fake, load(files), state)


async def test_an_edge_of_a_vlan_made_shared_elsewhere_is_read_and_written(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path, 20)
    share_guest_in_the_ui(fake, state)
    edit(files, SPOKE_2_FILE, f", {fixed('10.2.20.9')}", "")
    remove_guest_addresses(files, *SPOKE_EDGE_FILES)
    share_guest(files)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert shown(spoke_2_vlan(fake, state, 20))[0] == "172.16.20.1"
    edit(files, SPOKE_2_FILE, "10.2.10.1/24", "10.2.11.1/24")
    assert (await run(fake, load(files), state)).ok
    assert shown(spoke_2_vlan(fake, state, 20)) == ["172.16.20.1", True, []]
    assert writes(fake, since) == [UPDATE]


CANNOT: Final = (
    "refused: profiles/ut1-spoke.yaml:vlans.20.addressing: VLAN 20 (guest) cannot be"
)


async def refused(fake: FakeVco, files: Path, state: Path) -> str | None:
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert writes(fake, since) == []
    return report.refused


def share_as(files: Path, address: str) -> None:
    remove_guest_addresses(files, *SPOKE_EDGE_FILES)
    edit(files, SPOKE_FILE, PER_EDGE, SHARED.replace("172.16.20.1/24", address))


def store_fixed_ip(fake: FakeVco, state: Path) -> None:
    spoke_2_vlan(fake, state, 20)["fixedIp"] = [dict(FIXED_ROW)]


async def test_fixed_ips_that_would_stay_in_a_shared_network_refuse_the_run(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path, 20)
    edit(files, SPOKE_2_FILE, f", {fixed('10.2.20.9')}", "")
    share_as(files, "10.2.20.1/24")
    assert await refused(fake, files, state) == (
        f"{CANNOT} shared in 10.2.20.0/24 while edge ut1-spoke-2 has fixed IPs there:"
        " 10.2.20.9; remove them in a run before"
    )


async def test_a_shared_vlan_does_not_move_onto_an_edges_old_fixed_ips(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path)
    share_as(files, "172.16.20.1/24")
    assert (await run(fake, load(files), state)).ok
    store_fixed_ip(fake, state)
    edit(files, SPOKE_FILE, "172.16.20.1/24", "10.2.20.1/24")
    assert (await refused(fake, files, state) or "").startswith(
        f"{CANNOT} shared in 10.2.20.0/24 while edge ut1-spoke-2 has fixed IPs there"
    )


@pytest.mark.parametrize("change", [share_guest, trade_guest_and_voice])
async def test_fixed_ips_that_the_files_cannot_show_are_not_removed_unseen(
    tmp_path: Path, change: Callable[[Path], None]
) -> None:
    fake, state, files = await applied(tmp_path)
    edit(files, SPOKE_FILE, "{mode: server, lease: 4h}", "{mode: off}")
    assert (await run(fake, load(files), state)).ok
    store_fixed_ip(fake, state)
    text = (files / SPOKE_FILE).read_text()
    if change is share_guest:
        remove_guest_addresses(files, *SPOKE_EDGE_FILES)
        old = PER_EDGE.replace("{mode: server, lease: 4h}", "{mode: off}")
        new = SHARED.replace("{mode: server, lease: 4h}", "{mode: off}")
        assert old in text
        _ = (files / SPOKE_FILE).write_text(text.replace(old, new))
    else:
        change(files)
    assert (
        "while edge ut1-spoke-2 stores fixed IPs that no file shows, as the VLAN's"
        " DHCP server is off: 10.2.20.9; remove them in the VCO first"
    ) in (await refused(fake, files, state) or "")


async def test_a_shared_network_that_overlaps_an_edges_vlan_refuses_the_run(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path)
    share_as(files, "10.2.10.129/25")
    assert await refused(fake, files, state) == (
        f"{CANNOT} shared in 10.2.10.128/25 while edge ut1-spoke-2 has VLAN 10 (corp)"
        " in 10.2.10.0/24; use networks that do not overlap"
    )


async def test_a_shared_network_is_compared_by_vlan_id_when_two_have_one_name(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path)
    add_branch_segment(fake, state)
    in_the_vco(fake, state, add_beside_voice(40, "corp", segment_id=1))
    share_as(files, "10.2.10.129/25")
    assert await refused(fake, files, state) == (
        f"{CANNOT} shared in 10.2.10.128/25 while edge ut1-spoke-2 has VLAN 10 (corp)"
        " in 10.2.10.0/24; use networks that do not overlap"
    )
    edit(files, SPOKE_FILE, "10.2.10.129/25", "172.16.77.129/25")
    report = await run(fake, load(files), state)
    assert report.refused is None
    assert report.executed is not None
    assert report.executed.stop is None, report.executed.stop
    assert shown(spoke_2_vlan(fake, state, 20)) == ["172.16.77.129", False, []]


async def test_an_edge_moved_to_a_shared_vlan_does_not_keep_fixed_ips_in_it(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path)
    old = "  20: {address: 10.1.20.1/24"
    edit(files, SPOKE_EDGE_FILES[0], old, f"{old}, {fixed('10.1.20.9')}")
    add_spoke_b(files)
    edit(files, SPOKE_B_FILE, PER_EDGE, SHARED.replace("172.16.20", "10.1.20"))
    assert (await run(fake, load(files), state)).ok
    move_spoke_1(files)
    edit(files, SPOKE_EDGE_FILES[0], f"{old}, {fixed('10.1.20.9')}}}\n", "")
    assert (
        "VLAN 20 (guest) cannot be shared in 10.1.20.0/24 while edge ut1-spoke-1 has"
        " fixed IPs there: 10.1.20.9; remove them in a run before"
    ) in (await refused(fake, files, state) or "")


async def test_an_edge_whose_vlan_was_shared_for_a_while_is_read_and_written(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path)
    store_fixed_ip(fake, state)
    row = spoke_2_vlan(fake, state, 20)
    row.update({"cidrIp": "172.16.20.1", "cidrPrefix": 24})
    edit(files, SPOKE_2_FILE, "10.2.20.1/24", "172.16.20.1/24")
    assert (await run(fake, load(files), state)).ok
    edit(files, SPOKE_2_FILE, "172.16.20.1/24", "10.2.21.1/24")
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert shown(spoke_2_vlan(fake, state, 20)) == ["10.2.21.1", False, []]


@pytest.mark.parametrize(
    ("change", "vlan"),
    [
        (share_guest, "VLAN 20 (guest) cannot be shared in 172.16.20.0/24"),
        (trade_guest_and_voice, "VLAN 20 (voice) cannot be shared in 172.16.30.0/24"),
    ],
    ids=["share", "trade"],
)
async def test_a_take_over_of_a_vlan_made_shared_refuses_the_run(
    tmp_path: Path, change: Callable[[Path], None], vlan: str
) -> None:
    fake, state, files = await applied(tmp_path)
    edit(files, SPOKE_2_FILE, GUEST, "")
    take_over_guest(files)
    assert (await run(fake, load(files), state)).ok
    text = (files / SPOKE_2_FILE).read_text()
    _ = (files / SPOKE_2_FILE).write_text(text[: text.index("overrides:")])
    if change is share_guest:
        remove_guest_addresses(files, SPOKE_EDGE_FILES[0])
    else:
        edit(files, SPOKE_2_FILE, "vlans:\n", f"vlans:\n{GUEST}")
    change(files)
    assert await refused(fake, files, state) == (
        f"refused: profiles/ut1-spoke.yaml:vlans.20.addressing: {vlan} while edge"
        " ut1-spoke-2 takes it over; give it back on the edge in a run before"
    )


async def test_a_shared_vlan_that_an_edge_takes_over_in_the_vco_is_renamed(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path)
    spoke_2_vlan(fake, state, 30)["override"] = True
    edit(files, SPOKE_FILE, "name: voice", "name: phones")
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert writes(fake, since) == [UPDATE]
    assert spoke_2_vlan(fake, state, 30)["name"] == "phones"


async def test_a_per_edge_vlan_is_replaced_by_a_shared_one_with_another_id(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path, 20)
    edit(files, SPOKE_2_FILE, f", {fixed('10.2.20.9')}", "")
    remove_guest_addresses(files, *SPOKE_EDGE_FILES)
    share_guest(files)
    edit(files, SPOKE_FILE, "  20:\n", "  21:\n")
    edit(files, SPOKE_FILE, "[10, 20, 30]", "[10, 21, 30]")
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert writes(fake, since) == [UPDATE]
    assert {row["vlanId"] for row in spoke_2_networks(fake, state)} == {10, 21, 30}
    assert shown(spoke_2_vlan(fake, state, 21)) == ["172.16.20.1", True, []]
    assert await converged(fake, load(files), state)
