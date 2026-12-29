import copy
from pathlib import Path
from typing import Any, Final

import pytest
from drift_helpers import lines
from execute_helpers import (
    converged,
    device_settings_row,
    edge_configuration_named,
    make_port_unreadable,
    run,
    sent_since,
    u1_applied,
)
from fake_vco import UPDATE, FakeVco, held, rpc
from fake_vco_behaviours import NotModelled
from fill_helpers import row_named
from pyvelo.manage.model import ResourceKey
from schedule_helpers import copy_hub_and_spokes, edit, load
from vlan_override_helpers import edge_device_settings

SPOKE_1: Final = "ut1-spoke-1"
SPOKE_1_FILE: Final = "edges/ut1-spoke-1.yaml"
ISP_A: Final = (
    "  isp-a:\n    mode: private\n    interfaces: [GE3]\n    vlan: 104\n"
    "    bandwidth: {up_mbps: 50, down_mbps: 100}\n"
    "    static_sla: {latency_ms: 50, jitter_ms: 10, loss_pct: 1}\n"
)
ISP_B: Final = "  isp-b:\n    mode: public\n    interfaces: [GE4]\n"


def wan_module(fake: FakeVco) -> dict[str, Any]:
    return held(fake, edge_configuration_named(fake, SPOKE_1), "WAN")


def rows(fake: FakeVco) -> list[dict[str, Any]]:
    return wan_module(fake)["data"]["links"]


def updated_modules(fake: FakeVco, since: int) -> set[str]:
    return {
        fake.store.rows[module]["name"]
        for method, params in sent_since(fake, since)
        if method == UPDATE
        and isinstance(module := params.get("id"), int)
        and module in fake.store.rows
    }


async def with_links(tmp_path: Path) -> tuple[FakeVco, Path, Path]:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(
        files, SPOKE_1_FILE, "  SFP2: {}\n", f"  SFP2: {{}}\nwan_links:\n{ISP_A}{ISP_B}"
    )
    assert (await run(fake, load(files), state)).ok
    return fake, files, state


async def test_a_run_creates_the_links_a_file_states(tmp_path: Path) -> None:
    fake, files, state = await with_links(tmp_path)
    found = rows(fake)
    assert [(r["name"], r["upstreamMbps"], r["vlanId"]) for r in found] == [
        ("isp-a", "50", 104),
        ("isp-b", "", 2),
    ]
    assert found[0]["staticSLA"] == {
        "latencyMs": "50",
        "jitterMs": "10",
        "lossPct": "1",
    }
    assert await converged(fake, load(files), state)


async def test_a_run_renames_edits_and_deletes_links_in_place(tmp_path: Path) -> None:
    fake, files, state = await with_links(tmp_path)
    ids = {r["name"]: r["internalId"] for r in rows(fake)}
    edit(files, SPOKE_1_FILE, "  isp-a:\n", "  isp-c:\n    renamed_from: isp-a\n")
    edit(files, SPOKE_1_FILE, "    vlan: 104\n", "    mtu: 1400\n")
    edit(files, SPOKE_1_FILE, ISP_B, "")
    assert (await run(fake, load(files), state)).ok
    (row,) = rows(fake)
    assert (row["name"], row["internalId"], row["MTU"]) == ("isp-c", ids["isp-a"], 1400)
    assert (row["customVlanId"], row["vlanId"]) == (False, 104)
    assert await converged(fake, load(files), state)


async def test_a_run_changing_only_links_writes_the_wan_module_alone(
    tmp_path: Path,
) -> None:
    fake, files, state = await with_links(tmp_path)
    edit(files, SPOKE_1_FILE, ISP_B, f"{ISP_B}    mtu: 1400\n")
    sent = len(fake.calls)
    assert (await run(fake, load(files), state)).ok
    assert updated_modules(fake, sent) == {"WAN"}
    assert row_named(rows(fake), "isp-b")["MTU"] == 1400
    assert await converged(fake, load(files), state)


def edge_ports(fake: FakeVco, state: Path) -> list[dict[str, Any]]:
    edge = ResourceKey("Edge", SPOKE_1)
    return edge_device_settings(fake, state, edge)["routedInterfaces"]


def take_over_unread(fake: FakeVco, state: Path, port: str) -> None:
    row = row_named(edge_ports(fake, state), port)
    row |= {"override": True, "addressing": {"type": "PPPOE"}}


async def test_a_link_that_clashes_with_one_in_the_vco_is_refused_with_ports_unread(
    tmp_path: Path,
) -> None:
    fake, files, state = await with_links(tmp_path)
    take_over_unread(fake, state, "GE5")
    added = copy.deepcopy(row_named(rows(fake), "isp-a"))
    rows(fake).append(
        added | {"name": "isp-ui", "internalId": "ui", "logicalId": "ui", "vlanId": 7}
    )
    isp_d = ISP_A.replace("isp-a", "isp-d").replace("104", "7")
    edit(files, SPOKE_1_FILE, ISP_B, ISP_B + isp_d)
    sent = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.refused is not None
    assert "GE3 VLAN 7 carries more than one link" in report.refused
    assert updated_modules(fake, sent) == set()


def save_links(fake: FakeVco, links: list[dict[str, Any]]) -> dict[str, Any]:
    module = wan_module(fake)
    update = {"data": {"links": links}, "refs": {}}
    return rpc(
        fake, UPDATE, {"id": module["id"], "_update": update, "returnData": True}
    )


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"isp": "Example ISP"}, "value the Edge reports"),
        ({"networks": [{"internalId": "n1"}]}, "value the Edge reports"),
        ({"bwMeasurement": "USER_DEFINED", "upstreamMbps": 50}, "manual bandwidth"),
        ({"internalId": None}, "without an internalId"),
        ({"discovery": "AUTO_DISCOVERED"}, "changing a discovered WAN link"),
        (
            {"classesOfService": {"classId": None, "classesOfService": [{"id": "c"}]}},
            "a class of service without a static SLA",
        ),
    ],
)
async def test_the_fake_refuses_a_wan_write_no_capture_shows(
    tmp_path: Path, change: dict[str, Any], message: str
) -> None:
    fake, _, _ = await with_links(tmp_path)
    links = copy.deepcopy(rows(fake))
    links[0] |= change
    with pytest.raises(NotModelled, match=message):
        save_links(fake, links)


def take_over_ge3_with_a_link(files: Path) -> None:
    edit(files, SPOKE_1_FILE, "  GE3: {}\n", "")
    with (files / SPOKE_1_FILE).open("a") as file:
        _ = file.write(
            "overrides:\n  interfaces:\n"
            "    GE3: {mode: wan, addressing: dhcp, advertise: false,"
            " overlay: user_defined}\n"
            f"wan_links:\n{ISP_B.replace('GE4', 'GE3')}"
        )


async def test_a_user_defined_override_and_its_link_are_written_and_converge(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    take_over_ge3_with_a_link(files)
    sent = len(fake.calls)
    assert (await run(fake, load(files), state)).ok
    assert {"deviceSettings", "WAN"} <= updated_modules(fake, sent)
    ge3 = row_named(edge_ports(fake, state), "GE3")
    assert (ge3["override"], ge3["wanOverlay"]) == (True, "USER_DEFINED")
    assert [(r["name"], r["interfaces"]) for r in rows(fake)] == [("isp-b", ["GE3"])]
    assert await converged(fake, load(files), state)


@pytest.mark.parametrize("field", ["routedInterfaces", "bgp"])
async def test_a_link_waits_when_the_override_of_its_port_is_held(
    tmp_path: Path, field: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    take_over_ge3_with_a_link(files)
    settings = device_settings_row(fake, edge_configuration_named(fake, SPOKE_1))
    if field == "bgp":
        settings["data"]["segments"][0]["bgp"] = {"enabled": True, "ASN": "bad"}
    else:
        make_port_unreadable(settings)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.schedule is not None, report.refused
    assert ("wan_links",) in {h.change.path[:1] for h in report.schedule.held}
    assert sent_since(fake, since) == []


async def test_a_link_waits_with_the_address_of_its_port_when_that_is_held(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    dhcp = "GE3: {mode: wan, addressing: dhcp"
    edit(files, "profiles/ut1-spoke.yaml", dhcp, dhcp.replace("dhcp", "static"))
    old = "192.0.2.2/30, gateway: 192.0.2.1"
    edit(files, SPOKE_1_FILE, "  GE3: {}\n", f"  GE3: {{address: {old}}}\n")
    spoke_2 = "  GE3: {address: 192.0.2.6/30, gateway: 192.0.2.5}\n"
    edit(files, "edges/ut1-spoke-2.yaml", "  GE3: {}\n", spoke_2)
    with (files / SPOKE_1_FILE).open("a") as file:
        _ = file.write(
            "wan_links:\n  isp-a: {mode: private, interfaces: [GE3],"
            " source: 192.0.2.2, next_hop: 192.0.2.1}\n"
        )
    assert (await run(fake, load(files), state)).ok
    take_over_unread(fake, state, "GE3")
    new = "198.51.100.2/30, gateway: 198.51.100.1"
    edit(files, SPOKE_1_FILE, old, new)
    link = "source: 192.0.2.2, next_hop: 192.0.2.1"
    edit(files, SPOKE_1_FILE, link, link.replace("192.0.2", "198.51.100"))
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.schedule is not None, report.refused
    assert ("wan_links",) in {h.change.path[:1] for h in report.schedule.held}
    assert sent_since(fake, since) == []


async def test_changes_to_links_in_the_vco_show_while_their_port_cannot_be_read(
    tmp_path: Path,
) -> None:
    fake, files, state = await with_links(tmp_path)
    take_over_unread(fake, state, "GE4")
    rows(fake).remove(row_named(rows(fake), "isp-b"))
    row_named(rows(fake), "isp-a")["upstreamMbps"] = "70"
    since = len(fake.calls)
    drift = "\n".join(await lines(fake, load(files), state))
    assert "wan_links.isp-a.bandwidth" in drift
    assert "wan_links.isp-b.interfaces" in drift
    assert sent_since(fake, since) == []
