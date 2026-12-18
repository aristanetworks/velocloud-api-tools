import copy
from pathlib import Path
from typing import Any, Final

import pytest
from execute_helpers import converged, run, u1_applied
from fake_vco import UPDATE, FakeVco, held, rpc
from fake_vco_behaviours import NotModelled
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
    return held(fake, fake.store.stacks[edge][0], "WAN")


def rows(fake: FakeVco) -> list[dict[str, Any]]:
    return wan_module(fake)["data"]["links"]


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
        ({"bwMeasurement": "USER_DEFINED", "upstreamMbps": "2.5"}, "not a whole"),
        ({"staticSLA": {"latencyMs": "5", "lossPct": "0.5"}}, "not a whole"),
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
