import copy
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any, Final, cast

import pytest
import ui_bases
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.engine.diff import apply
from pyvelo.engine.document import (
    Context,
    DocumentError,
    Reading,
    plan_edits,
    read_document,
)
from pyvelo.engine.json import ABSENT, Json, Value, is_dict, is_list
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import schema_of

DS: Final = schema_of(DeviceSettingsData)
EDGE: Final = Scope("edge", "deviceSettings")
MODEL: Final = "edge6X0"

type Row = dict[str, Any]
type Rows = Callable[[Json], Value]


def _profile() -> Row:
    data = ui_bases.ui_module("deviceSettings", [])
    block = data["models"][MODEL]
    data["routedInterfaces"] = copy.deepcopy(block["routedInterfaces"])
    data["lan"]["interfaces"] = copy.deepcopy(block["lan"]["interfaces"])
    return data


def _edge() -> Row:
    return ui_bases.ui_module("deviceSettings", [], layer="edge")


def _named(rows: list[Row], name: str) -> Row:
    (row,) = [r for r in rows if r["name"] == name]
    return row


def _held(value: Json, *steps: str) -> Value:
    for step in steps:
        if not is_dict(value) or step not in value:
            return ABSENT
        value = value[step]
    return value


def _routed(value: Json) -> Value:
    return _held(value, "routedInterfaces")


def _networks(value: Json) -> Value:
    return _held(value, "lan", "networks")


def _ports(value: Json) -> Value:
    return _held(value, "lan", "interfaces")


def _subs(value: Json) -> Value:
    rows = _routed(value)
    if not is_list(rows):
        return ABSENT
    return _held(_named(cast("list[Row]", rows), "GE3"), "subinterfaces")


@dataclass(frozen=True)
class Case:
    stored: Row
    profile: Row
    doc: Json
    rows: Rows
    key: tuple[str, Json]
    sibling: tuple[str, Json]
    stated: tuple[str, Json]
    defaulted: tuple[str, Json]
    kept: tuple[str, Json] | None


def _routed_case() -> Case:
    profile, stored = _profile(), _edge()
    address = {"type": "STATIC", "cidrPrefix": 24, "netmask": "255.255.255.0"}
    theirs = _named(profile["routedInterfaces"], "GE3")
    theirs.update(pingResponse=False, advertise=False)
    theirs["addressing"] = {**address, "cidrIp": "192.0.2.1", "gateway": "192.0.2.254"}
    mine = _named(stored["routedInterfaces"], "GE3")
    mine.update(pingResponse=False, advertise=False)
    mine["addressing"] = {
        **address,
        "cidrIp": "198.51.100.7",
        "gateway": "198.51.100.1",
    }
    doc: Json = {
        "routedInterfaces": {
            "GE3": {"advertise": True, "addressing": {"type": "STATIC"}}
        }
    }
    return Case(
        stored,
        profile,
        doc,
        _routed,
        ("name", "GE3"),
        ("name", "GE4"),
        ("advertise", True),
        ("pingResponse", True),
        ("addressing", {**mine["addressing"]}),
    )


def _network_case() -> Case:
    profile, stored = _profile(), _edge()
    (theirs,) = profile["lan"]["networks"]
    theirs.update(pingResponse=False)
    guest = {**copy.deepcopy(theirs), "vlanId": 2, "name": "Guest"}
    profile["lan"]["networks"].append(guest)
    (mine,) = stored["lan"]["networks"]
    mine.update(override=False, pingResponse=False)
    mine["dhcp"]["override"] = False
    stored["lan"]["networks"].append(
        {
            **copy.deepcopy(mine),
            "vlanId": 2,
            "name": "Guest",
            "cidrIp": "192.0.2.65",
            "interfaces": [],
        }
    )
    return Case(
        stored,
        profile,
        {"lan": {"networks": {"Corporate": {"advertise": False}}}},
        _networks,
        ("vlanId", 1),
        ("vlanId", 2),
        ("advertise", False),
        ("pingResponse", True),
        ("cidrIp", mine["cidrIp"]),
    )


def _port_case() -> Case:
    profile, stored = _profile(), _edge()
    _named(profile["lan"]["interfaces"], "GE1").update(cwp=True)
    own = _named(profile["lan"]["interfaces"], "GE2")
    stored["lan"]["interfaces"] = [{**copy.deepcopy(own), "override": True}]
    return Case(
        stored,
        profile,
        {"lan": {"interfaces": {"GE1": {"disabled": True}}}},
        _ports,
        ("name", "GE1"),
        ("name", "GE2"),
        ("disabled", True),
        ("cwp", False),
        None,
    )


def _sub(number: int, **held: Json) -> Row:
    return {
        "subinterfaceId": number,
        "subinterfaceType": "SUB_INTERFACE",
        "vlanId": 100 + number,
        "segmentId": -1,
        "disabled": False,
        "advertise": False,
        "trusted": True,
        "addressing": {"type": "DHCP", "cidrIp": None, "cidrPrefix": None},
        **held,
    }


def _sub_case() -> Case:
    profile, stored = _profile(), _edge()
    _named(profile["routedInterfaces"], "GE3")["subinterfaces"] = [_sub(1), _sub(2)]
    _named(stored["routedInterfaces"], "GE3")["subinterfaces"] = [
        _sub(1, override=False, disabled=True),
        _sub(2, override=False),
    ]
    doc: Json = {
        "routedInterfaces": {"GE3": {"subinterfaces": {"1": {"advertise": True}}}}
    }
    return Case(
        stored,
        profile,
        doc,
        _subs,
        ("subinterfaceId", 1),
        ("subinterfaceId", 2),
        ("advertise", True),
        ("trusted", False),
        ("disabled", True),
    )


CASES: Final = {
    "routedInterfaces": _routed_case,
    "lan.networks": _network_case,
    "lan.interfaces": _port_case,
    "subinterfaces": _sub_case,
}


@pytest.fixture(params=list(CASES))
def case(request: pytest.FixtureRequest) -> Case:
    return CASES[cast("str", request.param)]()


def _reading(case: Case, profile: Value = None) -> Reading:
    held = case.profile if profile is None else profile
    return read_document(DS, case.doc, case.stored, ctx=Context(EDGE, profile=held))


def _saved(case: Case) -> Json:
    edits = plan_edits(DS, case.stored, _reading(case), EDGE)
    return apply(DS, edits, case.stored, EDGE)


def _row(rows: Value, key: tuple[str, Json]) -> Value:
    if not is_list(rows):
        return ABSENT
    found = [r for r in rows if is_dict(r) and r.get(key[0]) == key[1]]
    return found[0] if found else ABSENT


def _keys(rows: Value, field: str) -> list[Json]:
    return [cast("Row", r)[field] for r in rows] if is_list(rows) else []


def test_a_taken_over_item_is_template_kept_values_and_statement(case: Case) -> None:
    row = _row(case.rows(_saved(case)), case.key)
    assert is_dict(row)
    assert row["override"] is True
    for field, value in (case.stated, case.defaulted, case.kept or case.key):
        assert row[field] == value


def test_an_inherited_item_keeps_its_inheriting_form(case: Case) -> None:
    saved = _row(case.rows(_saved(case)), case.sibling)
    assert saved == _row(case.rows(case.stored), case.sibling)


def test_taking_over_one_item_leaves_its_siblings_and_order(case: Case) -> None:
    field = case.key[0]
    before = _keys(case.rows(case.stored), field)
    after = _keys(case.rows(_saved(case)), field)
    assert [k for k in after if k in before] == before
    assert [k for k in after if k not in before] in ([], [case.key[1]])


def test_an_item_take_over_warns_of_fields_moving_to_the_default(case: Case) -> None:
    notes = [n for n in _reading(case).notes if n.rule == "default_replaces_profile"]
    (note,) = notes
    assert case.defaulted[0] in note.names
    assert case.stated[0] not in note.names


def test_a_subinterface_is_taken_over_apart_from_its_parent() -> None:
    case = _sub_case()
    parent = _named(cast("list[Row]", _routed(_saved(case))), "GE3")
    assert parent.get("override") is not True
    held = _named(case.stored["routedInterfaces"], "GE3")
    assert parent["pingResponse"] == held["pingResponse"]
    taken_doc: Json = {"routedInterfaces": {"GE3": {"advertise": True}}}
    over = replace(_sub_case(), doc=taken_doc)
    parent = _named(cast("list[Row]", _routed(_saved(over))), "GE3")
    assert parent["override"] is True
    assert parent["subinterfaces"] == held["subinterfaces"]


def test_an_item_take_over_without_a_profile_is_refused() -> None:
    with pytest.raises(DocumentError) as raised:
        _reading(_port_case(), ABSENT)
    assert raised.value.rule == "profile_needed"


def test_a_port_merge_at_the_profiles_values_beside_an_own_port_takes_it_over() -> None:
    doc: Json = {"lan": {"interfaces": {"GE1": {"disabled": False}}}}
    case = replace(_port_case(), doc=doc)
    rows = _ports(_saved(case))
    assert _keys(rows, "name") == ["GE2", "GE1"]
    row = _row(rows, ("name", "GE1"))
    assert is_dict(row)
    assert (row["override"], row["cwp"]) == (True, False)
