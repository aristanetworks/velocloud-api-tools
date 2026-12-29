import copy
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Final, TypedDict

import pytest
from execute_helpers import (
    converged,
    run,
    u1_applied,
    writes,
)
from fake_vco import FakeVco
from fake_vco_seed import Row
from fill_helpers import row_named
from lab_stages import LAB, edge_at, edited
from put_context import desired_at, taking_over, written_at
from pydantic import TypeAdapter
from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.edge_lan import EdgeLan
from pyvelo.manage.bindings.helpers import (
    as_object,
    edge_profile_data,
    module_data,
    rows_at,
)
from pyvelo.manage.bindings.interface_rows import RowContext
from pyvelo.manage.bindings.interfaces_put import SWITCHED
from pyvelo.manage.bindings.module_writes import put_source
from pyvelo.manage.bindings.switched_rows import (
    read_switched_override,
    switched_override_row,
)
from pyvelo.manage.bindings.vlans_get import vlan_id_of
from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.load import Documents
from pyvelo.manage.model.edge import Edge
from pyvelo.manage.model.edge_overrides import PortOverride
from pyvelo.manage.model.edge_vlans import LocalVlan
from pyvelo.manage.model.profile import Access, Disabled, Trunk
from pyvelo.manage.read import read_edge
from pyvelo.manage.snapshot import EdgeWire
from schedule_edits import (
    SPOKE_EDGE_FILES,
    SPOKE_FILE,
    remove_guest_addresses,
    remove_guest_vlan,
)
from schedule_helpers import copy_hub_and_spokes, edit, load
from vlan_override_helpers import (
    SPOKE_2_FILE,
    spoke_2_lan,
    spoke_profile_family,
    stated,
)

STAGE: Final = "17-spoke-edges"
SPOKE: Final = "ut1-spoke-1"


class Case(TypedDict):
    case: str
    edge: dict[str, Json]
    profile: dict[str, Json]
    reads: dict[str, Json]
    vlans: dict[str, str]


CASES: Final = [
    TypeAdapter(Case).validate_json(line)
    for line in (LAB / "overrides" / "switched_rows.jsonl").read_text().splitlines()
]
MODES: Final = TypeAdapter[PortOverride](PortOverride)
CAMS: Final = LocalVlan.model_validate(
    {"vlan_id": 40, "address": "10.1.40.1/26", "advertise": True}
)
TRUNK: Final = Trunk(mode="trunk", vlans=("corp", "guest"), untagged="corp")


def context(case: Case) -> RowContext:
    return RowContext({int(i): (name,) for i, name in case["vlans"].items()}, {})


def ids(case: Case) -> dict[str, int]:
    return {name: int(i) for i, name in case["vlans"].items()}


@pytest.mark.parametrize("case", CASES, ids=[c["case"] for c in CASES])
def test_a_switched_take_over_reads_and_is_rebuilt_as_stored(case: Case) -> None:
    found = read_switched_override("port", case["edge"], case["profile"], context(case))
    assert found == MODES.validate_python(case["reads"])
    assert isinstance(found, Access | Trunk | Disabled)
    assert switched_override_row(case["profile"], found, ids(case)) == case["edge"]


def test_a_stored_row_with_override_false_still_reads_as_a_take_over() -> None:
    case = CASES[0]
    row = case["edge"] | {"override": False}
    found = read_switched_override("port", row, case["profile"], context(case))
    assert found == MODES.validate_python(case["reads"])


def test_a_take_over_with_other_l2_settings_is_held() -> None:
    case = CASES[0]
    row = copy.deepcopy(case["edge"])
    as_object(row["l2"])["speed"] = "1G"
    found = read_switched_override("port", row, case["profile"], context(case))
    assert found == Unrepresentable(
        'port: l2.speed is "1G", not "100M"; an override that changes it is not'
        " supported yet"
    )


def spoke() -> tuple[EdgeWire, Edge]:
    wire, names = edge_at(STAGE, SPOKE)
    observed = read_edge(wire, names)
    assert observed.held == {}
    assert isinstance(observed.value, Edge)
    return wire, observed.value


def lan(wire: EdgeWire) -> dict[str, Json]:
    return as_object(module_data(wire, "deviceSettings").get("lan"))


def ports_by_vlan(wire: EdgeWire) -> dict[int | None, Json]:
    return {
        vlan_id_of(row): row["interfaces"] for row in rows_at(lan(wire), "networks")
    }


def test_a_take_over_writes_the_profile_row_and_lists_each_vlans_ports() -> None:
    wire, edge = spoke()
    after = written_at(STAGE, wire, taking_over(edge, GE2=TRUNK))
    assert lan(after)["interfaces"] == [
        row_named(profile_ports(wire), "GE2")
        | {"override": True, "vlanIds": [10, 20], "untaggedVlan": 10}
    ]
    assert ports_by_vlan(after) == ports_by_vlan(wire) | {30: []}
    assert read_edge(after, edge_at(STAGE, SPOKE)[1]).value == taking_over(
        edge, GE2=TRUNK
    )


def test_a_trunk_names_a_local_vlan_and_lists_it_on_the_vlan() -> None:
    wire, edge = spoke()
    trunk = Trunk(mode="trunk", vlans=("cams", "corp"))
    stated = taking_over(edge, GE2=trunk).model_copy(
        update={"local_vlans": {"cams": CAMS}}
    )
    after = written_at(STAGE, wire, stated)
    assert row_named(rows_at(lan(after), "interfaces"), "GE2")["vlanIds"] == [10, 40]
    assert ports_by_vlan(after)[40] == ["GE2"]
    assert read_edge(after, edge_at(STAGE, SPOKE)[1]).value == stated


def test_giving_the_last_port_back_writes_an_empty_port_list() -> None:
    wire, edge = spoke()
    taken = written_at(STAGE, wire, taking_over(edge, GE1=Disabled(mode="disabled")))
    assert ports_by_vlan(taken)[10] == ["GE2"]
    back = written_at(STAGE, taken, edge)
    assert lan(back)["interfaces"] == []
    assert ports_by_vlan(back) == ports_by_vlan(wire)
    assert read_edge(back, edge_at(STAGE, SPOKE)[1]).value == edge


def profile_ports(wire: EdgeWire) -> list[dict[str, Json]]:
    data = edge_profile_data(wire, "deviceSettings")
    return rows_at(data, "models", "edge6X0", *SWITCHED)


def with_edge_rows(wire: EdgeWire, *rows: Mapping[str, Json]) -> EdgeWire:
    def change(modules: Row) -> None:
        modules["deviceSettings"]["data"]["lan"]["interfaces"] = list(rows)

    return edited(wire, change)


ROUTED_ON_GE1: Final = "the profile's port is switched; overriding it as routed"
SWITCHED_ON_GE3: Final = "the profile's port is routed; overriding it as switched"


def test_a_capability_change_or_wireless_row_holds_only_its_port() -> None:
    wire, _ = spoke()
    ge2 = row_named(profile_ports(wire), "GE2") | {"override": True}
    ge3 = row_named(profile_ports(wire), "GE1") | {"name": "GE3", "override": True}
    wireless = {"name": "WLAN1", "type": "wireless", "override": True}
    routed = rows_at(module_data(wire, "deviceSettings"), "routedInterfaces")
    ge1 = row_named(routed, "GE3") | {"name": "GE1"}
    ge1 |= {"override": True}

    def routed_ge1(modules: Row) -> None:
        modules["deviceSettings"]["data"]["routedInterfaces"].append(ge1)

    changed = edited(with_edge_rows(wire, ge2, ge3, wireless), routed_ge1)
    found = EdgeLan(changed, edge_at(STAGE, SPOKE)[1]).ports
    assert isinstance(found, dict)
    held = {
        port: value.reason
        for port, value in found.items()
        if isinstance(value, Unrepresentable)
    }
    assert held == {
        "GE1": f"port GE1: {ROUTED_ON_GE1} is not supported yet",
        "GE3": f"port GE3: {SWITCHED_ON_GE3} is not supported yet",
        "WLAN1": (
            "port WLAN1: overriding a port that is not wired or SFP is not"
            " supported yet"
        ),
    }
    assert found["GE2"] == Trunk(mode="trunk", vlans=("corp", "guest", "voice"))


def test_a_held_port_leaves_the_rest_of_the_edge_readable() -> None:
    wire, edge = spoke()
    ge2 = row_named(profile_ports(wire), "GE2") | {"override": True, "cwp": True}
    observed = read_edge(with_edge_rows(wire, ge2), edge_at(STAGE, SPOKE)[1])
    assert set(observed.held) == {
        ("interfaces", "GE2"),
        ("overrides", "interfaces", "GE2"),
    }
    assert isinstance(observed.value, Edge)
    assert observed.value.vlans == edge.vlans


def ge2_after_trunk_write(*released: FieldPath) -> Row:
    wire, edge = spoke()
    ge2 = row_named(profile_ports(wire), "GE2") | {"override": True, "cwp": True}
    ctx = replace(desired_at(STAGE), released=frozenset(released))
    after = put_source(
        with_edge_rows(wire, ge2), "deviceSettings", taking_over(edge, GE2=TRUNK), ctx
    )
    return row_named(rows_at(lan(after), "interfaces"), "GE2")


def test_a_write_leaves_a_held_port_as_the_vco_has_it() -> None:
    assert ge2_after_trunk_write()["cwp"] is True


def test_a_write_that_releases_a_held_port_rewrites_it() -> None:
    ge2 = ge2_after_trunk_write(("overrides", "interfaces", "GE2"))
    assert "cwp" not in ge2 or ge2["cwp"] is not True
    assert ge2["vlanIds"] == [10, 20]


TAKE_OVER_GE2: Final = (
    "overrides:\n  interfaces:\n"
    "    GE2: {mode: trunk, vlans: [cams, corp], untagged: corp}\n"
    "local_vlans:\n  cams: {vlan_id: 40, address: 10.2.40.1/26, advertise: true}\n"
)
GE2_INHERITED: Final = "  GE2: {}\n"


def profile_ge2(fake: FakeVco, state: Path) -> Row:
    return row_named(spoke_profile_family(fake, state)["lan"]["interfaces"], "GE2")


def vco_ports(fake: FakeVco, state: Path) -> dict[int, list[str]]:
    rows = spoke_2_lan(fake, state)["networks"]
    return {row["vlanId"]: row["interfaces"] for row in rows}


def taken_over(folder: Path) -> Documents:
    return stated(folder, remove=GE2_INHERITED, add=TAKE_OVER_GE2)


async def test_a_run_taking_a_switched_port_over_writes_it_and_converges(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    docs = taken_over(copy_hub_and_spokes(tmp_path))
    assert (await run(fake, docs, state)).ok
    [ge2] = spoke_2_lan(fake, state)["interfaces"]
    taken = {"override": True, "vlanIds": [10, 40], "untaggedVlan": 10}
    assert ge2 == profile_ge2(fake, state) | taken
    assert vco_ports(fake, state) == {10: ["GE1", "GE2"], 20: [], 30: [], 40: ["GE2"]}
    assert await converged(fake, docs, state)


async def test_a_run_giving_a_switched_port_back_drops_its_row_and_converges(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    before = vco_ports(fake, state)
    assert (await run(fake, taken_over(folder), state)).ok
    edit(folder, SPOKE_2_FILE, TAKE_OVER_GE2, "")
    edit(folder, SPOKE_2_FILE, "interfaces:\n", f"interfaces:\n{GE2_INHERITED}")
    docs = load(folder)
    assert (await run(fake, docs, state)).ok
    assert spoke_2_lan(fake, state)["interfaces"] == []
    assert vco_ports(fake, state) == before
    assert await converged(fake, docs, state)


async def test_a_profile_port_change_under_a_switched_take_over_converges(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    assert (await run(fake, taken_over(folder), state)).ok
    edit(
        folder,
        SPOKE_FILE,
        "GE1: {mode: access, vlan: corp}",
        "GE1: {mode: access, vlan: guest}",
    )
    docs = load(folder)
    assert (await run(fake, docs, state)).ok
    assert vco_ports(fake, state) == {10: ["GE2"], 20: ["GE1"], 30: [], 40: ["GE2"]}
    assert await converged(fake, docs, state)


async def test_switching_a_disabled_routed_port_is_refused_before_any_call(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    edit(
        folder,
        SPOKE_FILE,
        "GE3: {mode: routed, role: wan, addressing: dhcp, advertise: false}",
        "GE3: {mode: disabled}",
    )
    docs = stated(
        folder,
        remove="  GE3: {}\n",
        add="overrides:\n  interfaces:\n    GE3: {mode: access, vlan: corp}\n",
    )
    sent = len(writes(fake))
    report = await run(fake, docs, state)
    assert report.refused == (
        "refused: edges/ut1-spoke-2.yaml:overrides.interfaces.GE3: port GE3: the"
        " profile's port is routed; overriding it as access is not supported yet"
    )
    assert len(writes(fake)) == sent


GE2_GUEST: Final = (
    "overrides:\n  interfaces:\n    GE2: {mode: trunk, vlans: [corp, guest]}\n"
)
GUEST_OVERRIDE: Final = (
    "  vlans:\n    guest: {address: 10.2.20.1/24, advertise: true}\n"
)
PORT_REFUSAL: Final = (
    "profiles/ut1-spoke.yaml:vlans.guest: removing VLAN guest (VLAN ID 20) is"
    " refused while port GE2 of edge ut1-spoke-2 carries it in the VCO, which"
    " refuses the change; take it off GE2 on the edge first"
)
OVERRIDE_REFUSAL: Final = (
    "profiles/ut1-spoke.yaml:vlans.guest: removing VLAN guest (VLAN ID 20) is"
    " refused while edge ut1-spoke-2 takes it over in the VCO, which would keep it"
    " as a local VLAN of the edge; give it back on the edge first"
)


@pytest.mark.parametrize(
    ("vlan_override", "refused"),
    [("", [PORT_REFUSAL]), (GUEST_OVERRIDE, [OVERRIDE_REFUSAL])],
)
async def test_removing_a_vlan_an_edge_port_carries_is_refused_before_any_call(
    tmp_path: Path, vlan_override: str, refused: list[str]
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    guest = "  guest: {address: 10.2.20.1/24}\n"
    if vlan_override:
        edit(folder, SPOKE_2_FILE, guest, "")
    docs = stated(folder, remove=GE2_INHERITED, add=GE2_GUEST + vlan_override)
    assert (await run(fake, docs, state)).ok
    edit(folder, SPOKE_2_FILE, "[corp, guest]", "[corp]")
    if vlan_override:
        edit(folder, SPOKE_2_FILE, vlan_override, "")
    remove_guest_vlan(folder)
    files = SPOKE_EDGE_FILES[:1] if vlan_override else SPOKE_EDGE_FILES
    remove_guest_addresses(folder, *files)
    sent = len(writes(fake))
    report = await run(fake, load(folder), state)
    assert report.refused == "\n".join(f"refused: {line}" for line in refused)
    assert len(writes(fake)) == sent


def test_replacing_a_local_vlan_on_a_trunk_uses_the_original_port_read() -> None:
    wire, edge = spoke()
    trunk = Trunk(mode="trunk", vlans=("cams", "corp"))
    initial = taking_over(edge, GE2=trunk).model_copy(
        update={"local_vlans": {"cams": CAMS}}
    )
    before = written_at(STAGE, wire, initial)
    target = taking_over(edge, GE2=TRUNK)
    after = written_at(STAGE, before, target)
    assert row_named(rows_at(lan(after), "interfaces"), "GE2")["vlanIds"] == [10, 20]
    assert read_edge(after, edge_at(STAGE, SPOKE)[1]).value == target
    assert ports_by_vlan(before)[40] == ["GE2"]
    assert 40 not in ports_by_vlan(after)


async def test_removing_a_local_vlan_and_retargeting_its_trunk_converges(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    assert (await run(fake, taken_over(folder), state)).ok
    edit(
        folder,
        SPOKE_2_FILE,
        TAKE_OVER_GE2,
        "overrides:\n  interfaces:\n"
        "    GE2: {mode: trunk, vlans: [corp, guest], untagged: corp}\n",
    )
    docs = load(folder)
    assert (await run(fake, docs, state)).ok
    [ge2] = spoke_2_lan(fake, state)["interfaces"]
    assert ge2["vlanIds"] == [10, 20]
    assert vco_ports(fake, state) == {10: ["GE1", "GE2"], 20: ["GE2"], 30: []}
    assert await converged(fake, docs, state)


def test_renumbering_a_local_vlan_updates_an_unchanged_trunk() -> None:
    wire, edge = spoke()
    trunk = Trunk(mode="trunk", vlans=("cams", "corp"))
    initial = taking_over(edge, GE2=trunk).model_copy(
        update={"local_vlans": {"cams": CAMS}}
    )
    before = written_at(STAGE, wire, initial)
    renumbered = CAMS.model_copy(update={"vlan_id": 50})
    target = initial.model_copy(update={"local_vlans": {"cams": renumbered}})
    after = written_at(STAGE, before, target)
    assert row_named(rows_at(lan(after), "interfaces"), "GE2")["vlanIds"] == [10, 50]
    assert ports_by_vlan(after)[50] == ["GE2"]
    assert read_edge(after, edge_at(STAGE, SPOKE)[1]).value == target
