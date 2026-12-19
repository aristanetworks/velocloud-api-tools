from pathlib import Path, PurePosixPath
from typing import Any, Final

from execute_helpers import converged, device_settings_row, ids_of, run, u1_applied
from fake_vco import FakeVco
from pyvelo.config.drift_report import drift_lines
from pyvelo.config.load import Documents
from schedule_documents import DOCS
from schedule_helpers import SPOKE_2, copy_hub_and_spokes, edit, load

SPOKE_2_FILE: Final = PurePosixPath("edges/ut1-spoke-2.yaml")
GUEST: Final = "  guest: {address: 10.2.20.1/24}\n"
GUEST_OVERRIDE: Final = (
    "overrides:\n  vlans:\n    guest:\n      address: 10.2.20.1/25\n"
    "      dhcp: {mode: server, lease: 4h}\n"
)
CAMS: Final = (
    "local_vlans:\n  cams: {vlan_id: 40, address: 10.2.40.1/26,"
    " pool: {start: 10, size: 20}}\n"
)


def stated(folder: Path, *, remove: str = "", add: str = "") -> Documents:
    if remove:
        edit(folder, SPOKE_2_FILE, remove, "")
    with (folder / SPOKE_2_FILE).open("a") as file:
        _ = file.write(add)
    return load(folder)


def spoke_2_vlan(fake: FakeVco, state: Path, vlan_id: int) -> Any:
    stack = fake.store.stacks[ids_of(state)[SPOKE_2]][0]
    rows = device_settings_row(fake, stack)["data"]["lan"]["networks"]
    return next(row for row in rows if row["vlanId"] == vlan_id)


async def test_a_run_that_takes_a_vlan_over_writes_it_whole_and_converges(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    docs = stated(copy_hub_and_spokes(tmp_path), remove=GUEST, add=GUEST_OVERRIDE)
    assert (await run(fake, docs, state)).ok
    guest = spoke_2_vlan(fake, state, 20)
    flags = (guest["override"], guest["dhcp"]["override"], guest["ospf"]["override"])
    assert flags == (True, True, True)
    assert (guest["cidrPrefix"], guest["dhcp"]["leaseTimeSeconds"]) == (25, 14400)
    assert await converged(fake, docs, state)


async def test_a_run_that_gives_a_vlan_back_writes_it_inherited_and_converges(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    assert (await run(fake, stated(folder, remove=GUEST, add=GUEST_OVERRIDE), state)).ok
    edit(folder, SPOKE_2_FILE, GUEST_OVERRIDE, "")
    edit(folder, SPOKE_2_FILE, "vlans:\n", f"vlans:\n{GUEST}")
    docs = load(folder)
    assert (await run(fake, docs, state)).ok
    guest = spoke_2_vlan(fake, state, 20)
    assert (guest["override"], guest["cidrPrefix"]) == (False, 24)
    assert await converged(fake, docs, state)


async def test_a_run_that_adds_and_removes_a_local_vlan_converges(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    docs = stated(folder, add=CAMS)
    assert (await run(fake, docs, state)).ok
    cams = spoke_2_vlan(fake, state, 40)
    assert (cams["override"], cams["numDhcpAddr"], cams["interfaces"]) == (True, 20, [])
    assert await converged(fake, docs, state)
    edit(folder, SPOKE_2_FILE, CAMS, "")
    assert (await run(fake, load(folder), state)).ok
    stack = fake.store.stacks[ids_of(state)[SPOKE_2]][0]
    rows = device_settings_row(fake, stack)["data"]["lan"]["networks"]
    assert 40 not in [row["vlanId"] for row in rows]


async def test_a_vlan_taken_over_in_the_vco_is_one_drift_line(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    guest = spoke_2_vlan(fake, state, 20)
    guest["override"] = True
    for block in ("dhcp", "ospf"):
        guest[block] = {**guest.get(block, {"enabled": False}), "override": True}
    guest["angularUpdate"] = True
    report = await run(fake, DOCS, state)
    taken_over = (
        "edges/ut1-spoke-2.yaml vlans.guest (deviceSettings): last applied and files"
        " inherited from the profile, VCO overridden"
    )
    assert [*drift_lines(report.plan, report.guarded, report.files)] == [taken_over]
