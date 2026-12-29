from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Final

import pytest
import yaml
from drift_helpers import adopted
from edge_port_helpers import (
    LAN,
    LAN_ROW,
    USER_DEFINED,
    WAN,
    edge_folder,
    link,
    link_rows,
    port_row,
    refusal,
    with_ports,
    with_ports_applied,
)
from execute_helpers import converged, run, u1_applied, writes
from fake_vco import FakeVco
from fill_helpers import row_named
from lag_helpers import ui_joins
from pyvelo.core.json import Json
from pyvelo.manage.selection import Named
from pyvelo.manage.yaml_write import WriteRefused
from schedule_edits import SPOKE_FILE
from schedule_helpers import SPOKE_2, edit, load
from vlan_override_helpers import SPOKE_2_FILE, spoke_profile_family

PROFILE_GE3 = "GE3: {mode: wan, addressing: dhcp, advertise: false}"
MOVED_VLANS: Final[Mapping[str, Json]] = {
    "corp": {"address": "10.2.10.2/24"},
    "guest": {"address": "10.2.20.1/24"},
}
SECOND: Final[Json] = {"mode": "public", "interfaces": ["GE3"], "vlan": 7}
LINKED = {"GE3": {**WAN, **USER_DEFINED}}


async def test_a_port_with_a_link_stops_being_wan_in_a_second_run(
    tmp_path: Path,
) -> None:
    fake, state = await with_ports_applied(tmp_path, LINKED, wan_links=link("GE3"))
    docs = with_ports(tmp_path, {"GE3": LAN}, wan_links=link("GE5"))
    said = await refusal(fake, docs, state)
    assert (
        "overrides.interfaces.GE3: GE3 would be no routed wan port, and the edge's WAN"
        " links in the VCO still use GE3; remove that use first, then make this change"
        " in a run of its own" in said
    )
    moved = with_ports(tmp_path, {"GE3": WAN}, wan_links=link("GE5"))
    assert (await run(fake, moved, state)).ok
    assert (await run(fake, docs, state)).ok
    assert await converged(fake, docs, state)


async def test_a_profile_disables_a_port_that_an_edges_link_uses_in_a_second_run(
    tmp_path: Path,
) -> None:
    fake, state = await with_ports_applied(tmp_path, wan_links=link("GE3"))
    folder = edge_folder(tmp_path, wan_links=link("GE5"))
    moved = load(folder)
    edit(folder, SPOKE_FILE, PROFILE_GE3, "GE3: {mode: disabled}")
    said = await refusal(fake, load(folder), state)
    assert "interfaces.GE3: GE3 would be no routed wan port, and the edge's WAN" in said
    assert (await run(fake, moved, state)).ok
    assert (await run(fake, load(folder), state)).ok


async def test_no_link_is_added_on_a_port_made_lan_in_the_vco(tmp_path: Path) -> None:
    fake, state = await with_ports_applied(tmp_path, {"GE3": WAN})
    port_row(fake, state, "GE3").update(LAN_ROW)
    docs = with_ports(tmp_path, {"GE3": WAN}, wan_links=link("GE3"))
    said = await refusal(fake, docs, state)
    assert "wan_links.isp.interfaces: GE3 would be no routed wan port" in said


def _fast_lag(fake: FakeVco, state: Path) -> None:
    ui_joins(fake, state, "GE3")
    port_row(fake, state, "LAG1")["lacp"]["lacpRate"] = 1


def _described_member(fake: FakeVco, state: Path) -> None:
    ui_joins(fake, state, "GE3")
    port_row(fake, state, "GE3")["description"] = "to the core"


def _member_of_no_lag(fake: FakeVco, state: Path) -> None:
    ui_joins(fake, state, "GE3")
    port_row(fake, state, "LAG1")["slaveInterfaces"] = []


def _large_lan_port(fake: FakeVco, state: Path) -> None:
    row = port_row(fake, state, "GE3")
    row.update(LAN_ROW)
    row["override"] = True
    row["l2"]["MTU"] = 9000


@pytest.mark.parametrize(
    "changed", [_fast_lag, _described_member, _member_of_no_lag, _large_lan_port]
)
@pytest.mark.parametrize("beside", [False, True], ids=["alone", "with a port edit"])
async def test_no_link_is_added_on_an_unread_port_that_cannot_carry_one(
    tmp_path: Path, changed: Callable[[FakeVco, Path], None], *, beside: bool
) -> None:
    fake, state = await with_ports_applied(tmp_path)
    changed(fake, state)
    ports = {"GE4": WAN} if beside else None
    said = await refusal(
        fake, with_ports(tmp_path, ports, wan_links=link("GE3")), state
    )
    assert "wan_links.isp.interfaces: GE3 cannot be read: " in said


async def test_a_link_is_added_on_an_unread_port_that_is_still_wan(
    tmp_path: Path,
) -> None:
    ports = {"GE3": {**WAN, **USER_DEFINED}}
    fake, state = await with_ports_applied(tmp_path, ports, wan_links=link("GE3"))
    port_row(fake, state, "GE3")["l2"]["MTU"] = 9000
    docs = with_ports(tmp_path, ports, wan_links={**link("GE3"), "second": SECOND})
    said = (await run(fake, docs, state)).refused
    assert said is None


async def test_an_edge_on_a_profile_with_an_unread_port_is_refused_before_any_call(
    tmp_path: Path,
) -> None:
    ports = {"GE3": {**WAN, "description": "x"}}
    fake, state = await with_ports_applied(tmp_path, ports)
    family = spoke_profile_family(fake, state)
    row_named(family["routedInterfaces"], "GE3")["vlanId"] = 77
    docs = with_ports(tmp_path, ports, vlans=dict(MOVED_VLANS))
    said = await refusal(fake, docs, state)
    assert "profile: the ports of its profile cannot be read: " in said


async def test_a_new_edge_over_a_port_with_subinterfaces_is_refused_before_any_call(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = edge_folder(tmp_path)
    data = yaml.safe_load((folder / SPOKE_2_FILE).read_text())
    data["name"] = "ut1-spoke-9"
    del data["interfaces"]["GE3"]
    data["overrides"] = {"interfaces": {"GE3": dict(WAN)}}
    for name, vlan in data["vlans"].items():
        vlan["address"] = {"corp": "10.9.10.1/24", "guest": "10.9.20.1/24"}[name]
    _ = (folder / "edges/ut1-spoke-9.yaml").write_text(yaml.safe_dump(data))
    edit(folder, SPOKE_FILE, PROFILE_GE3, f"{PROFILE_GE3[:-1]}, description: core}}")
    family = spoke_profile_family(fake, state)
    row_named(family["routedInterfaces"], "GE3")["subinterfaces"] = [{}]
    said = await refusal(fake, load(folder), state)
    assert "overrides.interfaces.GE3: port GE3: " in said


@pytest.mark.parametrize("beside", [False, True], ids=["alone", "with a port edit"])
async def test_a_link_changes_beside_a_port_that_cannot_be_read(
    tmp_path: Path, *, beside: bool
) -> None:
    ports = {"GE3": WAN}
    fake, state = await with_ports_applied(tmp_path, ports, wan_links=link("GE5"))
    port_row(fake, state, "GE3")["l2"]["MTU"] = 9000
    docs = with_ports(
        tmp_path, ports | ({"GE4": WAN} if beside else {}), wan_links=link("GE6")
    )
    assert (await run(fake, docs, state)).ok
    assert [row["interfaces"] for row in link_rows(fake, state)] == [["GE6"]]
    assert port_row(fake, state, "GE3")["l2"]["MTU"] == 9000
    sent = len(writes(fake))
    assert (await run(fake, docs, state)).ok
    assert len(writes(fake)) == sent


async def test_adopting_a_port_without_its_moved_link_is_refused(
    tmp_path: Path,
) -> None:
    ports = {"GE3": WAN}
    fake, state = await with_ports_applied(tmp_path, ports, wan_links=link("GE3"))
    port_row(fake, state, "GE3").update(LAN_ROW)
    (row,) = link_rows(fake, state)
    row["interfaces"] = ["GE5"]
    folder = edge_folder(tmp_path, ports, wan_links=link("GE3"))
    before = (folder / SPOKE_2_FILE).read_text()
    port = Named(SPOKE_2, ("overrides",))
    with pytest.raises(WriteRefused, match="GE3 is not a routed wan port"):
        _ = await adopted(fake, load(folder), folder, state, port)
    assert (folder / SPOKE_2_FILE).read_text() == before
