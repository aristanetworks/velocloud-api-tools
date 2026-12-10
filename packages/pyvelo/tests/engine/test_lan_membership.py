import copy
from typing import Any, Final, Literal, cast

import pytest
import ui_bases
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.diff import Set, apply, diff
from pyvelo.engine.document import (
    Context,
    DocumentError,
    document,
    plan_edits,
    read_document,
)
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import ABSENT, Json, Value
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope, field_place, item_place, root_place
from pyvelo.engine.records import PROFILE_NEEDED_TO_OVERRIDE
from pyvelo.engine.repairs import repair_document, stored_repairs
from pyvelo.engine.schema import Object, schema_of
from pyvelo.engine.stated import stated
from pyvelo.engine.templates import taken_over_row

from .strategies import takes_over_without_a_profile

EDGE: Final = Scope(layer="edge", module="deviceSettings")
DS: Final = schema_of(DeviceSettingsData)
DELETE: Final[Json] = {"_op": "delete"}


def _port(name: str, *vlans: int, **held: Json) -> dict[str, Json]:
    row: dict[str, Json] = {
        "name": name,
        "type": "wired",
        "cwp": False,
        "portMode": "access",
        "vlanIds": list(vlans),
        "disabled": False,
    }
    row.update(held)
    return row


def _network(vlan: int, name: str, *ports: str, **held: Json) -> dict[str, Json]:
    base = ui_bases.ui_module("deviceSettings", [], layer="edge")["lan"]["networks"][0]
    row = copy.deepcopy(base)
    row.update(vlanId=vlan, name=name, interfaces=list(ports), override=True)
    if vlan != 1:
        row.update(cidrIp=f"10.0.{vlan}.1")
    row.update(held)
    return row


def _ds(layer: Literal["edge", "profile"], lan: dict[str, Any]) -> dict[str, Any]:
    data = ui_bases.ui_module("deviceSettings", [], layer=layer)
    data["lan"] = {**data["lan"], **lan}
    return data


def _profile() -> dict[str, Any]:
    networks = [_network(1, "Corporate"), _network(2, "Guest")]
    for row in networks:
        row.pop("interfaces")
        row.pop("override")
    return _ds(
        "profile",
        {"interfaces": [_port("GE1", 1), _port("GE2", 1)], "networks": networks},
    )


def _edge(
    networks: list[dict[str, Json]] | None = None,
    ports: list[dict[str, Json]] | None = None,
) -> dict[str, Any]:
    lan: dict[str, Json] = {
        "networks": [
            *(
                networks
                or [_network(1, "Corporate", "GE1", "GE2"), _network(2, "Guest")]
            )
        ]
    }
    if ports is not None:
        lan["interfaces"] = list(ports)
    return _ds("edge", lan)


def _saved(stored: Any, doc: Json, profile: Any = None) -> dict[str, Any]:
    held = _profile() if profile is None else profile
    reading = read_document(DS, doc, stored, ctx=Context(EDGE, profile=held))
    edits = plan_edits(DS, stored, reading, EDGE)
    saved = apply(DS, edits, stored, EDGE)
    assert isinstance(saved, dict)
    return saved


def _members(saved: dict[str, Any]) -> dict[int, Value]:
    return {n["vlanId"]: n.get("interfaces", ABSENT) for n in saved["lan"]["networks"]}


def _ports(saved: dict[str, Any]) -> Value:
    return saved["lan"].get("interfaces", ABSENT)


def _own(name: str, *vlans: int, **held: Json) -> dict[str, Json]:
    return {**_port(name, *vlans, **held), "override": True}


DEFAULT_L2: Final[Json] = {
    "autonegotiation": True,
    "speed": "100M",
    "duplex": "FULL",
    "MTU": 1500,
    "losDetection": False,
    "probeInterval": "3",
    "lldp": {"enabled": False},
}


def _taken(name: str, *vlans: int, **held: Json) -> dict[str, Json]:
    return _own(
        name,
        *vlans,
        **{
            "l2": DEFAULT_L2,
            "space": "Corporate Network",
            "untaggedVlan": "drop",
            **held,
        },
    )


def test_a_port_moved_to_another_vlan_moves_in_the_vlans_lists() -> None:
    stored = _edge(ports=[_own("GE1", 1)])
    saved = _saved(stored, {"lan": {"interfaces": {"GE1": {"vlanIds": [2]}}}})
    assert _ports(saved) == [_own("GE1", 2)]
    assert _members(saved) == {1: ["GE2"], 2: ["GE1"]}


def test_a_profile_port_taken_over_into_another_vlan_moves_in_the_vlans_lists() -> None:
    saved = _saved(_edge(), {"lan": {"interfaces": [_port("GE2", 2)]}})
    assert _ports(saved) == [_taken("GE2", 2)]
    assert _members(saved) == {1: ["GE1"], 2: ["GE2"]}


def _vlans(**lists: list[str]) -> Any:
    return {
        "lan": {
            "networks": {name: {"interfaces": ports} for name, ports in lists.items()}
        }
    }


def test_a_vlans_list_moving_a_profile_port_takes_the_port_over() -> None:
    saved = _saved(_edge(), _vlans(Corporate=["GE2"], Guest=["GE1"]))
    assert _ports(saved) == [_taken("GE1", 2)]
    assert _members(saved) == {1: ["GE2"], 2: ["GE1"]}


def test_a_vlans_list_adding_an_edge_port_adds_the_vlan_to_the_port() -> None:
    stored = _edge(ports=[_own("GE1", 1, portMode="trunk", untaggedVlan=1)])
    saved = _saved(stored, _vlans(Guest=["GE1"]))
    assert _ports(saved) == [_own("GE1", 1, 2, portMode="trunk", untaggedVlan=1)]
    assert _members(saved) == {1: ["GE1", "GE2"], 2: ["GE1"]}


def test_a_port_and_the_vlans_lists_stated_alike_are_written_as_stated() -> None:
    stored = _edge(ports=[_own("GE1", 1)])
    doc: Json = {
        "lan": {
            "interfaces": {"GE1": {"vlanIds": [2]}},
            "networks": {
                "Corporate": {"interfaces": ["GE2"]},
                "Guest": {"interfaces": ["GE1"]},
            },
        }
    }
    saved = _saved(stored, doc)
    assert _ports(saved) == [_own("GE1", 2)]
    assert _members(saved) == {1: ["GE2"], 2: ["GE1"]}


@pytest.mark.parametrize(
    ("networks", "vlan"),
    [
        ({"Guest": {"interfaces": []}}, 2),
        ({"Corporate": {"interfaces": ["GE1", "GE2"]}}, 1),
    ],
    ids=["new vlan", "old vlan"],
)
def test_a_port_and_a_vlans_list_stated_differently_are_refused(
    networks: Json, vlan: int
) -> None:
    stored = _edge(ports=[_own("GE1", 1)])
    doc: Json = {"lan": {"interfaces": {"GE1": {"vlanIds": [2]}}, "networks": networks}}
    with pytest.raises(DocumentError) as raised:
        _saved(stored, doc)
    assert raised.value.rule == "membership_disagrees"
    data = raised.value.data
    assert (data["port"], data["vlan"]) == ("GE1", vlan)
    why = cast("str", data["why"])
    assert f"GE1 on VLAN {vlan}" in why
    assert "disagreeing" in why
    assert "change GE1's vlanIds" in why
    assert f"state VLAN {vlan}'s interface list to match" in why


@pytest.mark.parametrize(
    "doc",
    [
        {"lan": {"interfaces": {"GE1": {"vlanIds": [2]}}}},
        _vlans(Corporate=["GE2"], Guest=["GE1"]),
    ],
    ids=["port", "vlans"],
)
def test_c2_the_other_side_of_a_membership_is_held_by_the_statement(doc: Json) -> None:
    stored = _edge(ports=[_own("GE1", 1)])
    reading = read_document(DS, doc, stored, ctx=Context(EDGE, profile=_profile()))
    edits = plan_edits(DS, stored, reading, EDGE)
    assert edits
    assert stated(DS, doc, stored, EDGE).unheld(edits) == []


def test_removing_an_edge_port_hands_it_back_to_the_profiles_vlans() -> None:
    networks = [_network(1, "Corporate", "GE2"), _network(2, "Guest", "GE1")]
    stored = _edge(networks, ports=[_own("GE1", 2)])
    saved = _saved(stored, {"lan": {"interfaces": {"GE1": DELETE}}})
    assert _ports(saved) is ABSENT
    assert _members(saved) == {1: ["GE2", "GE1"], 2: []}


def test_removing_one_of_two_edge_ports_keeps_the_other() -> None:
    networks = [_network(1, "Corporate"), _network(2, "Guest", "GE1", "GE2")]
    stored = _edge(networks, ports=[_own("GE1", 2), _own("GE2", 2)])
    saved = _saved(stored, {"lan": {"interfaces": {"GE1": DELETE}}})
    assert _ports(saved) == [_own("GE2", 2)]
    assert _members(saved) == {1: ["GE1"], 2: ["GE2"]}


def test_an_empty_edge_port_list_is_written_absent() -> None:
    networks = [_network(1, "Corporate", "GE2"), _network(2, "Guest", "GE1")]
    stored = _edge(networks, ports=[_own("GE1", 2)])
    saved = _saved(stored, {"lan": {"interfaces": []}})
    assert _ports(saved) is ABSENT
    assert _members(saved) == {1: ["GE2", "GE1"], 2: []}


@pytest.mark.parametrize(
    "doc",
    [
        {"lan": {"interfaces": [_port("GE1", 2)]}},
        {
            "lan": {
                "networks": {
                    "Corporate": {"interfaces": ["GE2"]},
                    "Guest": {"interfaces": ["GE1"]},
                }
            }
        },
    ],
    ids=["port", "vlans"],
)
def test_a_membership_change_keeps_an_inherited_vlan_inherited(doc: Json) -> None:
    networks = [
        _network(1, "Corporate", "GE1", "GE2", override=False),
        _network(2, "Guest", override=False),
    ]
    saved = _saved(_edge(networks), doc)
    assert _members(saved) == {1: ["GE2"], 2: ["GE1"]}
    assert [n["override"] for n in saved["lan"]["networks"]] == [False, False]


def test_stored_vlan_lists_unlike_the_ports_are_repaired_from_the_ports() -> None:
    networks = [_network(1, "Corporate", "GE1", "GE3"), _network(2, "Guest")]
    stored = _edge(networks, ports=[_own("GE2", 2)])
    found = [
        r
        for r in stored_repairs(DS, stored, EDGE, profile=_profile())
        if r.kind == "membership_disagrees"
    ]
    assert [cast("dict[str, Json]", r.reason)["interfaces"] for r in found] == [
        ["GE1"],
        ["GE2"],
    ]
    fix = repair_document(
        DS, found, ctx=Context(EDGE, profile=_profile()), stored=stored
    )
    saved = _saved(stored, fix)
    assert _members(saved) == {1: ["GE1"], 2: ["GE2"]}
    assert _ports(saved) == [_own("GE2", 2)]


def test_without_the_profile_only_the_edges_own_ports_are_judged() -> None:
    stored = _edge(ports=[_own("GE2", 2)])
    found = stored_repairs(DS, stored, EDGE)
    wanted = [
        cast("dict[str, Json]", r.reason)["interfaces"]
        for r in found
        if r.kind == "membership_disagrees"
    ]
    assert wanted == [["GE1"], ["GE2"]]


def test_a_vlans_list_naming_a_port_with_no_row_is_refused_before_the_save() -> None:
    units = {"deviceSettings": Unit("deviceSettings", 10, 5, _edge(), {})}
    plan = plan_configuration(
        "edge",
        100,
        units,
        {"deviceSettings": _vlans(Guest=["GE9"])},
        Facts(),
        Context(EDGE),
        profile={"deviceSettings": _profile()},
    )
    unknown = [
        cast("dict[str, Json]", r.data)["value"]
        for r in refusals(plan.findings)
        if r.rule == "reference_unknown"
    ]
    assert unknown == ["GE9"]


def test_c2_an_empty_port_list_written_absent_is_held_by_the_statement() -> None:
    networks = [_network(1, "Corporate", "GE2"), _network(2, "Guest", "GE1")]
    stored = _edge(networks, ports=[_own("GE1", 2)])
    doc: Json = {"lan": {"interfaces": []}}
    reading = read_document(DS, doc, stored, ctx=Context(EDGE, profile=_profile()))
    edits = plan_edits(DS, stored, reading, EDGE)
    assert edits
    assert stated(DS, doc, stored, EDGE).unheld(edits) == []


def test_a_port_named_by_key_without_the_profile_is_refused() -> None:
    doc: Json = {"lan": {"interfaces": {"GE1": {"vlanIds": [2]}}}}
    with pytest.raises(DocumentError) as raised:
        read_document(DS, doc, _edge(), ctx=Context(EDGE))
    assert raised.value.rule == "profile_needed"
    assert raised.value.data == {"why": PROFILE_NEEDED_TO_OVERRIDE}
    port = (FieldStep("lan"), FieldStep("interfaces"), ItemStep("GE1"))
    assert raised.value.path == Path(port)


def test_a_vlans_list_moving_profile_ports_without_the_profile_is_refused() -> None:
    doc = _vlans(Corporate=["GE2"], Guest=["GE1"])
    with pytest.raises(DocumentError) as raised:
        read_document(DS, doc, _edge(), ctx=Context(EDGE))
    assert raised.value.rule == "profile_needed"
    assert raised.value.data == {"why": PROFILE_NEEDED_TO_OVERRIDE}
    port = (FieldStep("lan"), FieldStep("interfaces"), ItemStep("GE1"))
    assert raised.value.path == Path(port)
    assert takes_over_without_a_profile(DS, raised.value, EDGE)


def test_vlan_lists_stated_in_another_order_are_the_same_membership() -> None:
    profile = _profile()
    profile["lan"]["interfaces"].append(_port("GE3", 1))
    networks = [_network(1, "Corporate", "GE1", "GE2", "GE3"), _network(2, "Guest")]
    stored = _edge(networks, ports=[_own("GE3", 1)])
    doc: Json = {
        "lan": {
            "interfaces": [_port("GE3", 1), _port("GE2", 2)],
            "networks": {
                "Corporate": {"interfaces": ["GE1", "GE3"]},
                "Guest": {"interfaces": ["GE2"]},
            },
        }
    }
    saved = _saved(stored, doc, profile)
    assert _members(saved) == {1: ["GE1", "GE3"], 2: ["GE2"]}


def test_a_written_vlan_list_keeps_its_order_and_appends_new_ports() -> None:
    networks = [_network(1, "Corporate", "GE2", "GE1"), _network(2, "Guest", "GE3")]
    profile = _profile()
    profile["lan"]["interfaces"].append(_port("GE3", 1))
    stored = _edge(networks, ports=[_own("GE3", 2)])
    saved = _saved(stored, {"lan": {"interfaces": {"GE3": {"vlanIds": [1]}}}}, profile)
    assert _members(saved) == {1: ["GE2", "GE1", "GE3"], 2: []}


def _disagreeing(stored: Any, profile: Any) -> list[Json]:
    return [
        cast("dict[str, Json]", r.reason)["interfaces"]
        for r in stored_repairs(DS, stored, EDGE, profile=profile)
        if r.kind == "membership_disagrees"
    ]


def _disabled_ge2() -> Any:
    profile = _profile()
    profile["lan"]["interfaces"][1]["disabled"] = True
    return profile


def test_a_disabled_port_is_on_no_vlan_list() -> None:
    profile = _disabled_ge2()
    stored = _edge([_network(1, "Corporate", "GE1"), _network(2, "Guest")])
    assert _disagreeing(stored, profile) == []
    saved = _saved(
        stored, {"lan": {"interfaces": [_port("GE2", 2, disabled=True)]}}, profile
    )
    assert _ports(saved) == [_taken("GE2", 2, disabled=True)]
    assert _members(saved) == {1: ["GE1"], 2: []}
    assert _disagreeing(saved, profile) == []


def test_disabling_a_port_off_its_vlan_list_writes_a_document_that_reads() -> None:
    stored = _edge(
        [_network(1, "Corporate", "GE1", "GE2"), _network(2, "Guest")],
        [_own("GE2", 1)],
    )
    after = _edge(
        [_network(1, "Corporate", "GE1"), _network(2, "Guest")],
        [_own("GE2", 1, disabled=True)],
    )
    doc = document(DS, diff(DS, stored, after, EDGE), stored, EDGE)
    saved = _saved(stored, doc)
    assert _ports(saved) == [_own("GE2", 1, disabled=True)]
    assert _members(saved) == {1: ["GE1"], 2: []}


def _trunk_ge2(**held: Json) -> dict[str, Any]:
    return _edge(
        [_network(1, "Corporate", "GE1", "GE2"), _network(2, "Guest", "GE2")],
        [_own("GE2", 1, 2, portMode="trunk", **held)],
    )


_GE2_OFF: Json = {"GE2": {"disabled": True}}


def test_a_port_disabled_and_dropped_from_one_list_leaves_every_list() -> None:
    doc: Json = {"lan": {"interfaces": _GE2_OFF, **_vlans(Corporate=["GE1"])["lan"]}}
    saved = _saved(_trunk_ge2(), doc)
    assert _members(saved) == {1: ["GE1"], 2: []}
    assert _disagreeing(saved, _profile()) == []


def test_a_port_disabled_but_still_named_on_another_list_is_refused() -> None:
    lists = _vlans(Corporate=["GE1"], Guest=["GE2"])["lan"]
    with pytest.raises(DocumentError) as raised:
        _saved(_trunk_ge2(), {"lan": {"interfaces": _GE2_OFF, **lists}})
    assert raised.value.rule == "membership_disagrees"
    data = raised.value.data
    assert (data["port"], data["vlan"]) == ("GE2", 2)


def test_a_stored_disabled_port_removed_from_a_list_reads() -> None:
    stored = _trunk_ge2(disabled=True)
    saved = _saved(stored, _vlans(Corporate=["GE1"], Guest=[]))
    assert _members(saved) == {1: ["GE1"], 2: []}
    assert _ports(saved) == stored["lan"]["interfaces"]
    assert _disagreeing(saved, _profile()) == []


@pytest.mark.parametrize("stored_off", [False, True], ids=["disabled here", "stored"])
def test_a_disabled_port_added_to_one_list_and_dropped_from_another_is_refused(
    *, stored_off: bool
) -> None:
    stored = _edge(ports=[_own("GE2", 1, disabled=stored_off)])
    lists = _vlans(Corporate=["GE1"], Guest=["GE2"])["lan"]
    with pytest.raises(DocumentError) as raised:
        _saved(stored, {"lan": {"interfaces": _GE2_OFF, **lists}})
    assert raised.value.rule == "membership_disagrees"
    data = raised.value.data
    assert (data["port"], data["vlan"]) == ("GE2", 2)
    assert "disabled" in cast("str", data["why"])


def test_a_vlan_list_naming_a_disabled_port_is_refused() -> None:
    stored = _edge([_network(1, "Corporate", "GE1"), _network(2, "Guest")])
    with pytest.raises(DocumentError) as raised:
        _saved(stored, _vlans(Guest=["GE2"]), _disabled_ge2())
    assert raised.value.rule == "membership_disagrees"
    data = raised.value.data
    assert (data["port"], data["vlan"]) == ("GE2", 2)
    assert "disabled" in cast("str", data["why"])


@pytest.mark.parametrize(
    "doc",
    [
        _vlans(Corporate=["GE2"], Guest=["GE1"]),
        {"lan": {"networks": {"Guest": {"cost": 7}}}},
    ],
    ids=["other port", "no list"],
)
def test_c2_a_vlan_statement_holds_no_edit_of_a_port_it_does_not_move(
    doc: Json,
) -> None:
    stored = _edge(ports=[_own("GE1", 1), _own("GE3", 1)])
    cwp = Path(
        (FieldStep("lan"), FieldStep("interfaces"), ItemStep("GE3"), FieldStep("cwp"))
    )
    edit = Set(cwp, before=False, after=True)
    assert stated(DS, doc, stored, EDGE).unheld([edit]) == [edit]


def test_c2_a_profile_port_taken_over_by_a_vlan_list_is_held() -> None:
    doc = _vlans(Corporate=["GE2"], Guest=["GE1"])
    stored = _edge()
    reading = read_document(DS, doc, stored, ctx=Context(EDGE, profile=_profile()))
    edits = plan_edits(DS, stored, reading, EDGE)
    assert edits
    assert stated(DS, doc, stored, EDGE).unheld(edits) == []


def test_c2_a_non_empty_port_list_written_absent_is_not_held() -> None:
    stored = _edge(ports=[_own("GE1", 1)])
    doc: Json = {"lan": {"interfaces": [_port("GE1", 2)]}}
    ports = Path((FieldStep("lan"), FieldStep("interfaces")))
    edit = Set(ports, before=[_own("GE1", 1)], after=ABSENT)
    assert stated(DS, doc, stored, EDGE).unheld([edit]) == [edit]


def test_a_taken_over_port_is_its_default_with_its_name_and_flag_on() -> None:
    lan = field_place(root_place(DS), DS.by_wire_or_key["lan"])
    ports = field_place(lan, cast("Object", lan.node).by_wire_or_key["interfaces"])
    at = item_place(ports, ItemStep("GE2"))
    assert taken_over_row(at, _port("GE2", 1), EDGE) == _taken("GE2")


def test_a_profile_port_addressed_by_name_is_taken_over() -> None:
    saved = _saved(_edge(), {"lan": {"interfaces": {"GE1": {"vlanIds": [2]}}}})
    by_vlans = _saved(_edge(), _vlans(Corporate=["GE2"], Guest=["GE1"]))
    assert _ports(saved) == [_taken("GE1", 2)] == _ports(by_vlans)
    assert _members(saved) == {1: ["GE2"], 2: ["GE1"]}


def test_a_whole_list_taking_a_profile_port_over_starts_from_its_default() -> None:
    profile = _profile()
    profile["lan"]["interfaces"][1]["cwp"] = True
    doc: Json = {"lan": {"interfaces": [{"name": "GE2", "vlanIds": [2]}]}}
    reading = read_document(DS, doc, _edge(), ctx=Context(EDGE, profile=profile))
    (note,) = [n for n in reading.notes if n.rule == "default_replaces_profile"]
    assert "cwp" in note.names
    assert _ports(_saved(_edge(), doc, profile)) == [_taken("GE2", 2)]


def test_a_vlans_list_taking_a_profile_port_over_warns_of_its_defaulted_fields() -> (
    None
):
    profile = _profile()
    (ge1,) = [p for p in profile["lan"]["interfaces"] if p["name"] == "GE1"]
    ge1["cwp"] = True
    doc = _vlans(Corporate=["GE2"], Guest=["GE1"])
    reading = read_document(DS, doc, _edge(), ctx=Context(EDGE, profile=profile))
    (note,) = [n for n in reading.notes if n.rule == "default_replaces_profile"]
    assert "cwp" in note.names
    assert "vlanIds" not in note.names
    assert _ports(_saved(_edge(), doc, profile)) == [_taken("GE1", 2)]
