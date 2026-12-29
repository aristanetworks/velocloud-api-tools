from collections.abc import Callable
from pathlib import Path
from typing import Final, NamedTuple

import pytest
from drift_helpers import rolled
from execute_helpers import (
    device_settings_row,
    ids_of,
    run,
    store_text,
    u1_applied,
    writes,
)
from fake_vco import UPDATE, FakeVco
from fake_vco_seed import Row
from fill_helpers import row_named
from pyvelo.manage.run_report import RunReport
from pyvelo.manage.selection import Named
from schedule_edits import SPOKE_FILE, add_lab_vlan
from schedule_helpers import SPOKE, SPOKE_2, copy_hub_and_spokes, edit, load
from vlan_override_helpers import (
    SPOKE_2_FILE,
    edge_device_settings,
    spoke_profile_family,
)

GE3: Final = ("overrides", "interfaces", "GE3")
DHCP: Final = "role: wan, addressing: dhcp, advertise: false"
STATIC: Final = "role: wan, addressing: static, address: 192.0.2.2/30, advertise: false"
GATEWAY: Final = f"{STATIC}, gateway: 192.0.2.1"
PROFILE_GE3: Final = (
    "GE3: {mode: routed, role: wan, addressing: dhcp, advertise: false}"
)
NO_GATEWAY: Final = "a dhcp port takes its gateway from the link; drop it"
OTHER_NETWORK: Final = (
    "192.0.2.1 is outside 198.51.100.0/30; write a gateway in the address's network"
)
NO_MODE: Final = "part of it would stay without the rest: it would have no mode"
NO_SEGMENT: Final = "a wan port belongs to no segment; drop segment"


class Applied(NamedTuple):
    fake: FakeVco
    state: Path
    folder: Path

    @property
    def row(self) -> Row:
        return self.port("GE3")

    def port(self, name: str) -> Row:
        rows = edge_device_settings(self.fake, self.state)["routedInterfaces"]
        return row_named(rows, name)

    def state_ge3(self, before: str, after: str) -> None:
        edit(self.folder, SPOKE_2_FILE, f"{before}}}", f"{after}}}")


async def overriding(root: Path, settings: str) -> Applied:
    fake, state = await u1_applied(root)
    folder = copy_hub_and_spokes(root)
    edit(folder, SPOKE_2_FILE, "  GE3: {}\n", "")
    with (folder / SPOKE_2_FILE).open("a") as file:
        _ = file.write(
            f"overrides:\n  interfaces:\n    GE3: {{mode: routed, {settings}}}\n"
        )
    assert (await run(fake, load(folder), state)).ok
    return Applied(fake, state, folder)


async def refused(made: Applied, *named: Named) -> str:
    since, stored = len(made.fake.calls), store_text(made.state)
    docs = load(made.folder)
    report = await (
        rolled(made.fake, docs, made.state, *named)
        if named
        else run(made.fake, docs, made.state)
    )
    assert writes(made.fake, since) == []
    assert store_text(made.state) == stored
    assert report.refused is not None
    return report.refused


async def settled(made: Applied, *fields: str) -> RunReport:
    named = [Named(SPOKE_2, (*GE3, field)) for field in fields]
    return await rolled(made.fake, load(made.folder), made.state, *named)


def told(field: str, why: str, left: str) -> str:
    at = ".".join((*GE3, field)).rstrip(".")
    return (
        f"refused: Edge ut1-spoke-2 {at}: the run would"
        f" leave a value that is not valid ({why}), because it keeps what was changed"
        f" in the VCO: {left}; roll that back too, or make the files state what the VCO"
        " holds"
    )


def _lan(row: Row) -> None:
    row.update(segmentId=0, wanOverlay="DISABLED")
    row["v6Detail"]["wanOverlay"] = "DISABLED"


def _gateway(row: Row) -> None:
    row["addressing"]["gateway"] = "192.0.2.1"


def _moved(row: Row) -> None:
    row["addressing"]["cidrIp"] = "198.51.100.2"


class Case(NamedTuple):
    before: str
    after: str
    change: Callable[[Row], None]
    refusal: str
    settles: str


CASES: Final[dict[str, Case]] = {
    "a gateway added in the files, another network in the VCO": Case(
        STATIC,
        GATEWAY,
        _moved,
        told(
            "gateway",
            OTHER_NETWORK,
            "overrides.interfaces.GE3.address"
            " (files 192.0.2.2/30, VCO 198.51.100.2/30)",
        ),
        "address",
    ),
    "dhcp in the files, a gateway in the VCO": Case(
        STATIC,
        DHCP,
        _gateway,
        told(
            "gateway",
            NO_GATEWAY,
            "overrides.interfaces.GE3.gateway (files absent, VCO 192.0.2.1)",
        ),
        "gateway",
    ),
}


@pytest.mark.parametrize("beside", [False, True], ids=["alone", "with a profile edit"])
@pytest.mark.parametrize("case", CASES.values(), ids=CASES)
async def test_a_change_that_does_not_fit_the_vcos_values_is_refused_before_any_call(
    tmp_path: Path, case: Case, *, beside: bool
) -> None:
    made = await overriding(tmp_path, case.before)
    case.change(made.row)
    made.state_ge3(case.before, case.after)
    if beside:
        edit(made.folder, SPOKE_FILE, "priority: high", "priority: low")
    assert await refused(made) == case.refusal
    assert (await settled(made, case.settles)).ok


async def test_a_roll_back_of_the_role_alone_is_refused_before_any_call(
    tmp_path: Path,
) -> None:
    made = await overriding(tmp_path, DHCP)
    _lan(made.row)
    assert await refused(made, Named(SPOKE_2, (*GE3, "role"))) == told(
        "segment",
        NO_SEGMENT,
        "overrides.interfaces.GE3.segment (files absent, VCO Global Segment)",
    )
    assert (await settled(made, "role", "segment")).ok


class Dropped(NamedTuple):
    before: str
    change: Callable[[Row], None]
    named: tuple[str, ...]
    left: str
    settles: tuple[str, ...]


DROPPED: Final[dict[str, Dropped]] = {
    "gateway in the VCO": Dropped(
        STATIC,
        _gateway,
        (),
        "overrides.interfaces.GE3.gateway (files absent, VCO 192.0.2.1)",
        ("gateway",),
    ),
    "LAN in the VCO, only the role rolled back": Dropped(
        DHCP,
        _lan,
        ("role",),
        "overrides.interfaces.GE3.segment (files absent, VCO Global Segment)",
        ("role", "segment"),
    ),
}


@pytest.mark.parametrize("case", DROPPED.values(), ids=DROPPED)
async def test_a_dropped_override_that_would_stay_in_part_is_refused_before_any_call(
    tmp_path: Path, case: Dropped
) -> None:
    made = await overriding(tmp_path, case.before)
    case.change(made.row)
    text = (made.folder / SPOKE_2_FILE).read_text()
    kept, _, _ = text.partition("overrides:\n")
    _ = (made.folder / SPOKE_2_FILE).write_text(
        kept.replace("  GE4: {}\n", "  GE3: {}\n  GE4: {}\n")
    )
    edit(made.folder, SPOKE_FILE, "priority: high", "priority: low")
    named = [Named(SPOKE_2, (*GE3, field)) for field in case.named]
    assert await refused(made, *named) == told("", NO_MODE, case.left)
    assert (await settled(made, *case.settles)).ok
    assert made.row["override"] is False


async def test_changes_that_may_not_be_the_cause_are_not_said_to_be_rolled_back(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    made = Applied(fake, state, copy_hub_and_spokes(tmp_path))
    profile = device_settings_row(fake, ids_of(state)[SPOKE])["data"]
    networks = profile["lan"]["networks"]
    corp, voice = (row_named(networks, name) for name in ("corp", "voice"))
    corp["dhcp"]["leaseTimeSeconds"] = 3600
    networks.remove(voice)
    ports = spoke_profile_family(fake, state)["lan"]["interfaces"]
    row_named(ports, "GE2")["vlanIds"].remove(voice["vlanId"])
    edit(
        made.folder,
        SPOKE_FILE,
        "GE1: {mode: access, vlan: corp}",
        "GE1: {mode: access, vlan: voice}",
    )
    text = await refused(made)
    assert "models.edge6X0.interfaces.GE1.vlan: the run would leave" in text
    assert "one or more of these changes made in the VCO may be the cause: " in text
    assert "vlans.corp.dhcp" in text
    assert "vlans.voice" in text
    assert "roll" not in text


async def test_a_vlan_id_used_twice_names_the_changed_vlans_as_possible_causes(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    made = Applied(fake, state, copy_hub_and_spokes(tmp_path))
    settings = device_settings_row(fake, ids_of(state)[SPOKE])
    networks = settings["data"]["lan"]["networks"]
    row_named(networks, "corp")["dhcp"]["leaseTimeSeconds"] = 3600
    row_named(networks, "voice")["vlanId"] = 40
    ports = spoke_profile_family(fake, state)["lan"]["interfaces"]
    row_named(ports, "GE2")["vlanIds"] = [10, 20, 40]
    add_lab_vlan(made.folder)
    text = await refused(made)
    assert "Profile ut1-spoke vlans: the run would leave" in text
    assert "VLAN ID 40 is used by" in text
    assert "may be the cause: vlans.corp.dhcp" in text
    assert "vlans.voice.vlan_id (files 30, VCO 40)" in text
    assert "roll" not in text


async def test_a_field_that_does_not_fit_rolls_back_together_with_an_unread_port(
    tmp_path: Path,
) -> None:
    made = await overriding(tmp_path, STATIC)
    _gateway(made.row)
    made.state_ge3(STATIC, DHCP)
    ge4 = made.port("GE4")
    ge4 |= {"override": True, "addressing": {**ge4["addressing"], "type": "PPPOE"}}
    report = await rolled(
        made.fake,
        load(made.folder),
        made.state,
        Named(SPOKE_2, (*GE3, "gateway")),
        Named(SPOKE_2, ("interfaces", "GE4")),
    )
    assert report.ok
    assert made.row["addressing"]["gateway"] is None
    assert made.port("GE4")["override"] is False


async def test_a_file_that_states_what_the_vco_holds_is_not_refused(
    tmp_path: Path,
) -> None:
    made = await overriding(tmp_path, STATIC)
    _gateway(made.row)
    made.state_ge3(STATIC, GATEWAY)
    since = len(made.fake.calls)
    assert (await run(made.fake, load(made.folder), made.state)).ok
    assert writes(made.fake, since) == []


async def test_a_trusted_port_that_checks_as_specific_is_no_change(
    tmp_path: Path,
) -> None:
    made = await overriding(tmp_path, DHCP)
    ports = spoke_profile_family(made.fake, made.state)["routedInterfaces"]
    rows = [made.row, row_named(ports, "GE3"), row_named(ports, "GE4")]
    for row in rows:
        row |= {"trusted": True, "rpf": "SPECIFIC"}
    since = len(made.fake.calls)
    assert (await run(made.fake, load(made.folder), made.state)).ok
    assert writes(made.fake, since) == []
    edit(made.folder, SPOKE_FILE, "priority: high", "priority: low")
    edit(made.folder, SPOKE_2_FILE, "10.2.10.1/24", "10.2.10.9/24")
    assert (await run(made.fake, load(made.folder), made.state)).ok
    assert writes(made.fake, since) == [UPDATE, UPDATE]
    ports = spoke_profile_family(made.fake, made.state)["routedInterfaces"]
    rows = [made.row, row_named(ports, "GE3"), row_named(ports, "GE4")]
    assert [(row["trusted"], row["rpf"]) for row in rows] == [(True, "SPECIFIC")] * 3


async def test_drift_that_no_write_touches_is_not_refused(tmp_path: Path) -> None:
    made = await overriding(tmp_path, STATIC)
    _gateway(made.row)
    edit(made.folder, SPOKE_FILE, "priority: high", "priority: low")
    edit(made.folder, SPOKE_2_FILE, "10.2.10.1/24", "10.2.10.9/24")
    since = len(made.fake.calls)
    report = await run(made.fake, load(made.folder), made.state)
    assert report.refused is None
    assert writes(made.fake, since) == [UPDATE, UPDATE]
    assert made.row["addressing"]["gateway"] == "192.0.2.1"


async def test_a_port_the_same_run_changes_in_the_profile_is_checked_at_its_write(
    tmp_path: Path,
) -> None:
    made = await overriding(tmp_path, STATIC)
    _gateway(made.row)
    made.state_ge3(STATIC, DHCP)
    lldp = PROFILE_GE3.replace("}", ", lldp: true}")
    edit(made.folder, SPOKE_FILE, PROFILE_GE3, lldp)
    since = len(made.fake.calls)
    report = await run(made.fake, load(made.folder), made.state)
    assert report.refused is None
    assert writes(made.fake, since) == [UPDATE]
    assert report.executed is not None
    assert report.executed.stop is not None
    assert report.executed.stop.reason == (
        f"cannot build the write: overrides.interfaces.GE3.gateway: {NO_GATEWAY}"
    )
