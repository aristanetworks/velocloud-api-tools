from pathlib import Path

import pytest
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
from execute_helpers import converged, run, writes
from pyvelo.manage.selection import Named
from pyvelo.manage.yaml_write import WriteRefused
from schedule_edits import SPOKE_FILE
from schedule_helpers import SPOKE_2, edit, load
from vlan_override_helpers import SPOKE_2_FILE

PROFILE_GE3 = "GE3: {mode: wan, addressing: dhcp, advertise: false}"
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
