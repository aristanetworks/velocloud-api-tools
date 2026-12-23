import copy
from pathlib import Path
from typing import Any, Final

import pytest
from execute_helpers import (
    converged,
    device_settings_row,
    run,
    sent_since,
    u1_applied,
)
from fake_vco import UPDATE, FakeVco, held, rpc
from fake_vco_behaviours import NotModelled
from fill_helpers import row_named
from schedule_helpers import copy_hub_and_spokes, edit, load

SPOKE_1_FILE: Final = "edges/ut1-spoke-1.yaml"
ISP_A: Final = (
    "  isp-a:\n    mode: private\n    interfaces: [GE3]\n    vlan: 104\n"
    "    bandwidth: {up_mbps: 50, down_mbps: 100}\n"
    "    static_sla: {latency_ms: 50, jitter_ms: 10, loss_pct: 1}\n"
)
ISP_B: Final = "  isp-b:\n    mode: public\n    interfaces: [GE4]\n"


def wan_module(fake: FakeVco) -> dict[str, Any]:
    (edge,) = (e for e, row in fake.store.edges.items() if row["name"] == "ut1-spoke-1")
    return held(fake, fake.store.stacks[edge].edge, "WAN")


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
            "    GE3: {mode: routed, role: wan, addressing: dhcp,"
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
    (edge,) = (e for e, row in fake.store.edges.items() if row["name"] == "ut1-spoke-1")
    stack = fake.store.stacks[edge].edge
    assert {"deviceSettings", "WAN"} <= updated_modules(fake, sent)
    ge3 = row_named(device_settings_row(fake, stack)["data"]["routedInterfaces"], "GE3")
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
    (edge,) = (e for e, row in fake.store.edges.items() if row["name"] == "ut1-spoke-1")
    settings = device_settings_row(fake, fake.store.stacks[edge].edge)["data"]
    if field == "bgp":
        settings["segments"][0]["bgp"] = {"enabled": True, "ASN": "bad"}
    else:
        settings["routedInterfaces"][0]["override"] = "bad"
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.schedule is not None, report.refused
    assert ("wan_links",) in {h.change.path[:1] for h in report.schedule.held}
    assert sent_since(fake, since) == []
