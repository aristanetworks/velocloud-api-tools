import copy
import re
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any, Final, cast

import pytest
import ui_bases
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.engine.diff import Locator, apply
from pyvelo.engine.document import (
    Context,
    DocumentError,
    Reading,
    plan_edits,
    read_document,
)
from pyvelo.engine.export import named
from pyvelo.engine.json import ABSENT, Json, Value, is_dict, is_list
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import RESET_BY_TAKE_OVER
from pyvelo.engine.schema import schema_of
from pyvelo.engine.stated import stated

from .document_support import (
    follows_item_take_over,
    states_an_entry_a_take_over_resets,
)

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
    restated: Json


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
        {"routedInterfaces": {"GE3": {"advertise": False}}},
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
        {"lan": {"networks": {"Corporate": {"advertise": theirs["advertise"]}}}},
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
        {"lan": {"interfaces": {"GE1": {"disabled": False}}}},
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
        {"routedInterfaces": {"GE3": {"subinterfaces": {"1": {"advertise": False}}}}},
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


def test_stating_a_field_at_the_profiles_value_takes_the_item_over(
    case: Case,
) -> None:
    restated = replace(case, doc=case.restated)
    row = _row(case.rows(_saved(restated)), case.key)
    assert is_dict(row)
    assert row["override"] is True
    assert row[case.defaulted[0]] == case.defaulted[1]
    (note,) = [
        n for n in _reading(restated).notes if n.rule == "default_replaces_profile"
    ]
    assert case.defaulted[0] in note.names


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


EDGE_LOCAL: Final[dict[str, tuple[Callable[[], Case], Json, tuple[str, ...], Json]]] = {
    "routedInterfaces": (
        _routed_case,
        {"routedInterfaces": {"GE3": {"addressing": {"cidrIp": "198.51.100.9"}}}},
        ("addressing", "cidrIp"),
        "198.51.100.9",
    ),
    "lan.networks": (
        _network_case,
        {"lan": {"networks": {"Corporate": {"cost": 7}}}},
        ("cost",),
        7,
    ),
    "subinterfaces": (
        _sub_case,
        {"routedInterfaces": {"GE3": {"subinterfaces": {"1": {"disabled": False}}}}},
        ("disabled",),
        False,
    ),
}


@pytest.mark.parametrize("name", list(EDGE_LOCAL))
@pytest.mark.parametrize("with_profile", [True, False], ids=["profile", "no profile"])
def test_stating_only_edge_local_fields_leaves_the_item_inheriting(
    name: str, *, with_profile: bool
) -> None:
    build, doc, path, value = EDGE_LOCAL[name]
    case = replace(build(), doc=doc)
    profile = case.profile if with_profile else ABSENT
    reading = read_document(DS, doc, case.stored, ctx=Context(EDGE, profile=profile))
    saved = apply(DS, plan_edits(DS, case.stored, reading, EDGE), case.stored, EDGE)
    before = _row(case.rows(case.stored), case.key)
    row = _row(case.rows(saved), case.key)
    assert is_dict(before)
    assert is_dict(row)
    assert row.get("override") is not True
    assert _held(row, *path) == value
    assert {k: v for k, v in row.items() if k != path[0]} == {
        k: v for k, v in before.items() if k != path[0]
    }
    assert [n for n in reading.notes if n.rule == "default_replaces_profile"] == []


@pytest.mark.parametrize("name", list(EDGE_LOCAL))
def test_a_take_over_without_a_profile_starts_from_the_default(name: str) -> None:
    case = EDGE_LOCAL[name][0]()
    reading = read_document(DS, case.doc, case.stored, ctx=Context(EDGE))
    saved = apply(DS, plan_edits(DS, case.stored, reading, EDGE), case.stored, EDGE)
    row = _row(case.rows(saved), case.key)
    assert is_dict(row)
    assert row["override"] is True
    assert row[case.stated[0]] == case.stated[1]
    assert row[case.defaulted[0]] == case.defaulted[1]
    assert [n for n in reading.notes if n.rule == "default_replaces_profile"] == []


EXPORTED: Final[dict[str, tuple[Callable[[Json], Value], Json]]] = {
    "routedInterfaces": (
        lambda doc: _held(doc, "routed_interfaces"),
        {
            "name": "GE3",
            "addressing": {
                "cidr_prefix": 24,
                "netmask": "255.255.255.0",
                "cidr_ip": "198.51.100.7",
                "gateway": "198.51.100.1",
            },
            "override": False,
        },
    ),
    "lan.networks": (
        lambda doc: _held(doc, "lan", "networks"),
        {
            "vlan_id": 1,
            "cidr_ip": "192.0.2.1",
            "cidr_prefix": 24,
            "interfaces": ["GE1", "GE2"],
        },
    ),
    "subinterfaces": (
        lambda doc: _held(
            cast("list[Row]", _held(doc, "routed_interfaces"))[0], "subinterfaces"
        ),
        {
            "subinterface_id": 1,
            "subinterface_type": "SUB_INTERFACE",
            "vlan_id": 101,
            "disabled": True,
            "override": False,
        },
    ),
}


@pytest.mark.parametrize("name", list(EDGE_LOCAL))
@pytest.mark.parametrize("with_profile", [True, False], ids=["profile", "no profile"])
def test_an_inheriting_item_exports_as_its_key_and_edge_local_values(
    name: str, *, with_profile: bool
) -> None:
    case = EDGE_LOCAL[name][0]()
    profile = case.profile if with_profile else ABSENT
    exported = named(DS, case.stored, EDGE, profile=profile)
    rows, item = EXPORTED[name]
    found = rows(exported)
    assert is_list(found)
    assert found[0] == item
    reading = read_document(
        DS, exported, case.stored, ctx=Context(EDGE, profile=profile)
    )
    assert plan_edits(DS, case.stored, reading, EDGE) == ()


def _stale_network(*, profile: bool, edge: bool | None) -> tuple[Row, Row]:
    held, stored = _profile(), _edge()
    (theirs,) = held["lan"]["networks"]
    (mine,) = stored["lan"]["networks"]
    mine.update(override=False, baseDhcpAddr=50, numDhcpAddr=100)
    mine["dhcp"]["override"] = False
    mine["ospf"]["override"] = False
    theirs["bindEdgeAddress"] = profile
    mine.pop("bindEdgeAddress", None)
    if edge is not None:
        mine["bindEdgeAddress"] = edge
    return held, stored


def _stale_routed(profile_type: str, edge_type: str) -> tuple[Row, Row]:
    profile, stored = _profile(), _edge()
    address = {
        "cidrIp": "198.51.100.7",
        "cidrPrefix": 24,
        "netmask": "255.255.255.0",
        "gateway": "198.51.100.1",
    }
    theirs = _named(profile["routedInterfaces"], "GE3")
    mine = _named(stored["routedInterfaces"], "GE3")
    theirs["addressing"] = (
        {"type": profile_type, **address}
        if profile_type == "STATIC"
        else {"type": profile_type}
    )
    mine["addressing"] = {"type": edge_type, **address}
    mine["override"] = False
    return profile, stored


STALE: Final[dict[str, Callable[[], tuple[Row, Row]]]] = {
    "network bound on the edge only": lambda: _stale_network(profile=False, edge=True),
    "network bound on the profile only": lambda: _stale_network(
        profile=True, edge=None
    ),
    "network unbound on the edge only": lambda: _stale_network(
        profile=True, edge=False
    ),
    "routed static on the edge only": lambda: _stale_routed("DHCP", "STATIC"),
    "routed static on the profile only": lambda: _stale_routed("STATIC", "DHCP"),
}


@pytest.mark.parametrize("name", list(STALE))
@pytest.mark.parametrize("with_profile", [True, False], ids=["profile", "no profile"])
def test_an_inheriting_item_unlike_its_profile_exports_and_reads_back_with_no_plan(
    name: str, *, with_profile: bool
) -> None:
    profile, stored = STALE[name]()
    held = profile if with_profile else ABSENT
    exported = named(DS, stored, EDGE, profile=held)
    reading = read_document(DS, exported, stored, ctx=Context(EDGE, profile=held))
    assert plan_edits(DS, stored, reading, EDGE) == ()


def _exported_routed(doc: Json) -> Value:
    return _held(doc, "routed_interfaces")


def _exported_sub(doc: Json) -> Value:
    rows = _held(doc, "routed_interfaces")
    if not is_list(rows):
        return ABSENT
    return _held(_named(cast("list[Row]", rows), "GE3"), "subinterfaces")


EXPORTED_TAKEN: Final[dict[str, tuple[Rows, tuple[str, Json], bool]]] = {
    "routedInterfaces": (_exported_routed, ("name", "GE3"), True),
    "lan.networks": (_networks, ("vlan_id", 1), False),
    "lan.interfaces": (_ports, ("name", "GE1"), False),
    "subinterfaces": (_exported_sub, ("subinterface_id", 1), True),
}


@pytest.mark.parametrize("name", list(CASES))
@pytest.mark.parametrize("with_profile", [True, False], ids=["profile", "no profile"])
def test_a_taken_over_item_exports_and_reads_back_with_no_plan(
    name: str, *, with_profile: bool
) -> None:
    case = CASES[name]()
    saved = _saved(case)
    profile = case.profile if with_profile else ABSENT
    exported = named(DS, saved, EDGE, profile=profile)
    rows, key, shown = EXPORTED_TAKEN[name]
    row = _row(rows(exported), key)
    assert is_dict(row)
    assert row[case.stated[0]] == case.stated[1]
    assert row.get("override") is (True if shown else None)
    if case.kept is not None and not is_dict(case.kept[1]):
        assert row[re.sub("([A-Z])", r"_\1", case.kept[0]).lower()] == case.kept[1]
    reading = read_document(DS, exported, saved, ctx=Context(EDGE, profile=profile))
    assert plan_edits(DS, saved, reading, EDGE) == ()


def _merged(under: Json, over: Json) -> Json:
    if is_dict(under) and is_dict(over):
        out = dict(under)
        for key, value in over.items():
            out[key] = _merged(out[key], value) if key in out else value
        return out
    return over


@pytest.mark.parametrize("name", list(EDGE_LOCAL))
def test_a_take_over_is_excused_only_when_the_statement_warrants_it(
    name: str,
) -> None:
    build, local, _, _ = EDGE_LOCAL[name]
    case = build()
    over = _merged(local, case.doc)
    ctx = Context(EDGE, profile=case.profile)
    reading = read_document(DS, over, case.stored, ctx=ctx)
    edits = plan_edits(DS, case.stored, reading, EDGE)
    before = Locator(DS, case.stored, EDGE)
    after = Locator(DS, reading.value, EDGE)
    held = stated(DS, over, case.stored, EDGE)

    def excused(doc: Json) -> bool:
        said = stated(DS, doc, case.stored, EDGE)
        return all(
            follows_item_take_over(e, before, after, ctx, said=said, held=held)
            for e in edits
        )

    assert edits
    assert excused(over)
    assert not excused(local)


def _with_mac_bypass(*, override: bool) -> Row:
    stored = _routed_case().stored
    ge3 = _named(stored["routedInterfaces"], "GE3")
    if override:
        ge3["override"] = True
    ge3["radiusAuthentication"] = {
        "enabled": True,
        "macBypass": [{"address": "00:00:00:00:00:01", "description": ""}],
        "aclCheck": False,
    }
    return stored


_ADDED_MAC = Path(
    (
        FieldStep("routedInterfaces"),
        ItemStep("GE3"),
        FieldStep("radiusAuthentication"),
        FieldStep("macBypass"),
        ItemStep("00:00:00:00:00:02"),
    )
)


def test_an_anchor_into_a_list_a_take_over_resets_is_refused() -> None:
    stored = _with_mac_bypass(override=False)
    doc: Json = {
        "routedInterfaces": {
            "GE3": {
                "radiusAuthentication": {
                    "macBypass": {
                        "00:00:00:00:00:02": {
                            "_op": "add",
                            "_position": {"after": "00:00:00:00:00:01"},
                        }
                    }
                }
            }
        }
    }
    ctx = Context(EDGE, profile=_routed_case().profile)
    with pytest.raises(DocumentError) as raised:
        read_document(DS, doc, stored, ctx=ctx)
    assert raised.value.rule == "reset_by_take_over"
    assert states_an_entry_a_take_over_resets(DS, raised.value, stored, ctx, doc)


_OPTIONS: Final = [
    {"option": 6, "value": "8.8.8.8", "type": "ip"},
    {"option": 15, "value": "example.com", "type": "string"},
]


def _with_options(*, override: bool) -> Case:
    case = _network_case()
    _named(case.profile["lan"]["networks"], "Corporate")["dhcp"]["options"] = (
        copy.deepcopy(_OPTIONS)
    )
    mine = _named(case.stored["lan"]["networks"], "Corporate")
    mine["dhcp"]["options"] = copy.deepcopy(_OPTIONS)
    if override:
        mine["override"] = True
        mine["dhcp"]["override"] = True
    return case


def _options_doc(options: Json) -> Json:
    return {"lan": {"networks": {"Corporate": {"dhcp": {"options": options}}}}}


def _saved_options(case: Case, doc: Json) -> Value:
    saved = _saved(replace(case, doc=doc))
    return _held(cast("Json", _row(_networks(saved), ("vlanId", 1))), "dhcp", "options")


@pytest.mark.parametrize(
    "edit",
    [{"value": "1.1.1.1"}, {"value": "1.1.1.1", "type": "ip"}],
    ids=["one field", "every required field"],
)
@pytest.mark.parametrize("with_profile", [True, False], ids=["profile", "no profile"])
def test_an_entry_edit_in_a_list_a_take_over_resets_is_refused(
    edit: Json, *, with_profile: bool
) -> None:
    case = _with_options(override=False)
    profile = case.profile if with_profile else ABSENT
    ctx = Context(EDGE, profile=profile)
    doc = _options_doc({"6": edit})
    with pytest.raises(DocumentError) as raised:
        read_document(DS, doc, case.stored, ctx=ctx)
    assert raised.value.rule == "reset_by_take_over"
    assert raised.value.data == {"entry": "6", "why": RESET_BY_TAKE_OVER}
    assert raised.value.path.steps[-3:] == (
        FieldStep("dhcp"),
        FieldStep("options"),
        ItemStep(6),
    )
    assert states_an_entry_a_take_over_resets(DS, raised.value, case.stored, ctx, doc)


def test_a_whole_list_statement_in_a_take_over_holds_the_stated_list() -> None:
    stated_options: Json = [{"option": 6, "value": "1.1.1.1", "type": "ip"}]
    options = _saved_options(
        _with_options(override=False), _options_doc(stated_options)
    )
    assert options == stated_options


def test_an_entry_edit_in_an_own_item_keeps_the_other_entries() -> None:
    options = _saved_options(
        _with_options(override=True), _options_doc({"6": {"value": "1.1.1.1"}})
    )
    assert options == [{**_OPTIONS[0], "value": "1.1.1.1"}, _OPTIONS[1]]


def test_an_entry_edit_refusal_elsewhere_stays_a_failure() -> None:
    case = _with_options(override=False)
    ctx = Context(EDGE, profile=case.profile)
    doc = _options_doc({"6": {"value": "1"}})
    with pytest.raises(DocumentError) as raised:
        read_document(DS, doc, case.stored, ctx=ctx)
    own = _with_options(override=True)
    error = raised.value
    assert not states_an_entry_a_take_over_resets(DS, error, own.stored, ctx, doc)
    empty = _network_case()
    ctx = Context(EDGE, profile=empty.profile)
    assert not states_an_entry_a_take_over_resets(DS, error, empty.stored, ctx, doc)


def _mac_add(*fields: tuple[str, Json]) -> Json:
    entry: dict[str, Json] = {"_op": "add", **dict(fields)}
    return {
        "routedInterfaces": {
            "GE3": {"radiusAuthentication": {"macBypass": {_ADDED: entry}}}
        }
    }


_ADDED: Final = "00:00:00:00:00:02"


def test_an_add_to_a_list_a_take_over_resets_is_refused_when_it_drops_entries() -> None:
    stored = _with_mac_bypass(override=False)
    ctx = Context(EDGE, profile=_routed_case().profile)
    doc = _mac_add()
    with pytest.raises(DocumentError) as raised:
        read_document(DS, doc, stored, ctx=ctx)
    assert raised.value.rule == "reset_by_take_over"
    assert raised.value.path == _ADDED_MAC
    assert states_an_entry_a_take_over_resets(DS, raised.value, stored, ctx, doc)
    own = _with_mac_bypass(override=True)
    assert not states_an_entry_a_take_over_resets(DS, raised.value, own, ctx, doc)


def test_an_add_to_a_list_a_take_over_resets_is_read_when_it_drops_nothing() -> None:
    case = _routed_case()
    ge3 = _named(case.stored["routedInterfaces"], "GE3")
    ge3["radiusAuthentication"] = {"enabled": True, "macBypass": [], "aclCheck": False}
    ctx = Context(EDGE, profile=case.profile)
    reading = read_document(DS, _mac_add(("description", "")), case.stored, ctx=ctx)
    saved = apply(DS, plan_edits(DS, case.stored, reading, EDGE), case.stored, EDGE)
    row = _named(cast("list[Row]", _routed(saved)), "GE3")
    assert row["override"] is True
    assert row["radiusAuthentication"]["macBypass"] == [
        {"address": _ADDED, "description": ""}
    ]


def _guest_options_case() -> Case:
    case = _network_case()
    _named(case.profile["lan"]["networks"], "Guest")["dhcp"]["options"] = copy.deepcopy(
        _OPTIONS
    )
    networks = case.stored["lan"]["networks"]
    case.stored["lan"]["networks"] = [n for n in networks if n["name"] != "Guest"]
    return case


def _guest_doc(options: Json) -> Json:
    return {"lan": {"networks": {"Guest": {"dhcp": {"options": options}}}}}


@pytest.mark.parametrize(
    "options",
    [{"6": {"value": "1.1.1.1"}}, {"6": {"_op": "delete"}}],
    ids=["edit", "delete"],
)
def test_an_entry_statement_taking_a_profile_item_over_is_refused(
    options: Json,
) -> None:
    case = _guest_options_case()
    ctx = Context(EDGE, profile=case.profile)
    doc = _guest_doc(options)
    with pytest.raises(DocumentError) as raised:
        read_document(DS, doc, case.stored, ctx=ctx)
    assert raised.value.rule == "reset_by_take_over"
    assert raised.value.path.steps[-4:] == (
        ItemStep(2),
        FieldStep("dhcp"),
        FieldStep("options"),
        ItemStep(6),
    )
    assert states_an_entry_a_take_over_resets(DS, raised.value, case.stored, ctx, doc)
    own = _guest_options_case()
    _named(own.profile["lan"]["networks"], "Guest")["dhcp"]["options"] = []
    ctx = Context(EDGE, profile=own.profile)
    assert not states_an_entry_a_take_over_resets(
        DS, raised.value, own.stored, ctx, doc
    )


def _mac_delete(stored: Row, profile: Row, *held: str) -> Value:
    ge3 = _named(stored["routedInterfaces"], "GE3")
    ge3["radiusAuthentication"]["macBypass"] = [
        {"address": address, "description": ""} for address in held
    ]
    doc: Json = {
        "routedInterfaces": {
            "GE3": {"radiusAuthentication": {"macBypass": {held[0]: {"_op": "delete"}}}}
        }
    }
    ctx = Context(EDGE, profile=profile)
    reading = read_document(DS, doc, stored, ctx=ctx)
    saved = apply(DS, plan_edits(DS, stored, reading, EDGE), stored, EDGE)
    return _named(cast("list[Row]", _routed(saved)), "GE3")


def test_deleting_the_only_entry_of_a_list_a_take_over_resets_reads_as_stated() -> None:
    row = _mac_delete(
        _with_mac_bypass(override=False), _routed_case().profile, "00:00:00:00:00:01"
    )
    assert cast("Row", row)["override"] is True
    assert cast("Row", row)["radiusAuthentication"]["macBypass"] == []
    stored = _with_mac_bypass(override=False)
    doc: Json = {
        "routedInterfaces": {
            "GE3": {
                "radiusAuthentication": {
                    "macBypass": {"00:00:00:00:00:01": {"_op": "delete"}}
                }
            }
        }
    }
    ctx = Context(EDGE, profile=_routed_case().profile)
    reading = read_document(DS, doc, stored, ctx=ctx)
    assert "nothing_to_delete" not in {n.rule for n in reading.notes}


def test_deleting_one_entry_that_drops_the_others_is_refused() -> None:
    stored, profile = _with_mac_bypass(override=False), _routed_case().profile
    ctx = Context(EDGE, profile=profile)
    with pytest.raises(DocumentError) as raised:
        _mac_delete(stored, profile, "00:00:00:00:00:01", _ADDED)
    assert raised.value.rule == "reset_by_take_over"
    deleted = "00:00:00:00:00:01"
    doc: Json = {
        "routedInterfaces": {
            "GE3": {"radiusAuthentication": {"macBypass": {deleted: {"_op": "delete"}}}}
        }
    }
    assert states_an_entry_a_take_over_resets(DS, raised.value, stored, ctx, doc)
    alone = _with_mac_bypass(override=False)
    assert not states_an_entry_a_take_over_resets(DS, raised.value, alone, ctx, doc)


@pytest.mark.parametrize("with_profile", [True, False], ids=["profile", "no profile"])
def test_a_subinterface_taken_over_inside_a_taken_over_parent_is_excused(
    *, with_profile: bool
) -> None:
    case = _sub_case()
    doc: Json = {
        "routedInterfaces": {
            "GE3": {"advertise": True, "subinterfaces": {"1": {"advertise": True}}}
        }
    }
    ctx = Context(EDGE, profile=case.profile if with_profile else ABSENT)
    reading = read_document(DS, doc, case.stored, ctx=ctx)
    edits = plan_edits(DS, case.stored, reading, EDGE)
    trusted = Path(
        (
            FieldStep("routedInterfaces"),
            ItemStep("GE3"),
            FieldStep("subinterfaces"),
            ItemStep(1),
            FieldStep("trusted"),
        )
    )
    assert any(e.path == trusted for e in edits)
    before = Locator(DS, case.stored, EDGE)
    after = Locator(DS, reading.value, EDGE)
    said = stated(DS, doc, case.stored, EDGE)
    assert all(
        follows_item_take_over(e, before, after, ctx, said=said, held=said)
        for e in said.unheld(edits)
    )


def _taken_routed(doc: Json, case: Case | None = None) -> tuple[Row, Reading]:
    held = _routed_case() if case is None else case
    taken = replace(held, doc={"routedInterfaces": {"GE3": doc}})
    row = _row(_routed(_saved(taken)), ("name", "GE3"))
    assert is_dict(row)
    assert row["override"] is True
    return cast("Row", row), _reading(taken)


_ADDRESS: Final = ("cidrIp", "cidrPrefix", "netmask", "gateway")


def _taken_note(reading: Reading) -> Any:
    (note,) = [n for n in reading.notes if n.rule == "default_replaces_profile"]
    return note


def test_stating_an_addressing_type_takes_an_inheriting_interface_over() -> None:
    row, _ = _taken_routed({"addressing": {"type": "DHCP"}})
    assert cast("Row", row["addressing"])["type"] == "DHCP"


def test_stating_the_running_addressing_type_keeps_the_edges_address() -> None:
    row, reading = _taken_routed({"addressing": {"type": "STATIC"}})
    mine = _named(_routed_case().stored["routedInterfaces"], "GE3")["addressing"]
    assert row["addressing"] == mine
    assert not [n for n in _taken_note(reading).names if n.startswith("addressing")]


def test_a_take_over_by_another_field_runs_the_default_addressing_type() -> None:
    row, reading = _taken_routed({"trusted": True})
    addressing = cast("Row", row["addressing"])
    assert (addressing["type"], addressing["cidrIp"]) == ("DHCP", None)
    note = _taken_note(reading)
    assert {"addressing.type", *(f"addressing.{a}" for a in _ADDRESS)} <= set(
        note.names
    )
    assert "addressing.type" in note.why
    assert "trusted" not in note.names


@pytest.mark.parametrize("kind", ["DHCP", "PPPOE"])
def test_a_take_over_stating_another_addressing_type_names_the_address_it_drops(
    kind: str,
) -> None:
    row, reading = _taken_routed({"advertise": True, "addressing": {"type": kind}})
    addressing = cast("Row", row["addressing"])
    assert (addressing["type"], addressing["cidrIp"]) == (kind, None)
    names = set(_taken_note(reading).names)
    assert {f"addressing.{a}" for a in _ADDRESS} <= names
    assert "addressing.type" not in names


def test_a_take_over_runs_the_default_v6_addressing_type() -> None:
    case = _routed_case()
    static: Row = {"type": "STATIC", "cidrPrefix": 64, "netmask": None}
    theirs = _named(case.profile["routedInterfaces"], "GE3")["v6Detail"]
    theirs["addressing"] = {**static, "cidrIp": "2001:db8::1", "gateway": None}
    mine = _named(case.stored["routedInterfaces"], "GE3")["v6Detail"]
    mine["addressing"] = {**static, "cidrIp": "2001:db8:1::7", "gateway": None}
    row, reading = _taken_routed({"advertise": True}, case)
    v6 = cast("Row", cast("Row", row["v6Detail"])["addressing"])
    assert (v6["type"], v6["cidrIp"]) == ("DHCP_STATELESS", None)
    names = _taken_note(reading).names
    assert {"v6Detail.addressing.type", "v6Detail.addressing.cidrIp"} <= set(names)


def test_a_network_take_over_keeps_the_address_its_default_binding_keeps() -> None:
    case = _network_case()
    row = _row(case.rows(_saved(case)), case.key)
    mine = _named(case.stored["lan"]["networks"], "Corporate")
    assert is_dict(row)
    assert (row["override"], row["cidrIp"]) == (True, mine["cidrIp"])
    assert "cidrIp" not in _taken_note(_reading(case)).names


def test_an_inheriting_interface_holding_its_own_addressing_type_stays_inheriting() -> (
    None
):
    case = _routed_case()
    mine = _named(case.stored["routedInterfaces"], "GE3")
    mine["override"] = False
    mine["addressing"] = {
        "type": "DHCP",
        "cidrIp": None,
        "cidrPrefix": None,
        "netmask": None,
        "gateway": None,
    }
    exported = named(DS, case.stored, EDGE, profile=case.profile)
    row = _row(_exported_routed(exported), ("name", "GE3"))
    assert is_dict(row)
    assert row.get("override") is False
    assert "type" not in cast("Row", row.get("addressing", {}))
    for doc in (exported, {}):
        reading = read_document(
            DS, doc, case.stored, ctx=Context(EDGE, profile=case.profile)
        )
        assert plan_edits(DS, case.stored, reading, EDGE) == ()


def test_a_taken_over_subinterface_keeps_its_own_static_address() -> None:
    case = _sub_case()
    static: Row = {"type": "STATIC", "cidrPrefix": 24}
    (theirs, _) = _named(case.profile["routedInterfaces"], "GE3")["subinterfaces"]
    theirs["addressing"] = {**static, "cidrIp": "192.0.2.9"}
    (mine, _) = _named(case.stored["routedInterfaces"], "GE3")["subinterfaces"]
    mine["addressing"] = {**static, "cidrIp": "198.51.100.9"}
    row = _row(case.rows(_saved(case)), case.key)
    assert is_dict(row)
    assert row["override"] is True
    assert row["addressing"] == mine["addressing"]


def test_a_take_over_without_a_profile_names_the_edge_address_it_drops() -> None:
    case = _routed_case()
    doc: Json = {"routedInterfaces": {"GE3": {"trusted": True}}}
    reading = read_document(DS, doc, case.stored, ctx=Context(EDGE))
    saved = apply(DS, plan_edits(DS, case.stored, reading, EDGE), case.stored, EDGE)
    row = _row(_routed(saved), case.key)
    assert is_dict(row)
    addressing = cast("Row", row["addressing"])
    assert (row["override"], addressing["type"], addressing["cidrIp"]) == (
        True,
        "DHCP",
        None,
    )
    note = _taken_note(reading)
    assert set(note.names) == {f"addressing.{a}" for a in _ADDRESS}
    assert "addressing.type" in note.why
    assert "profile" not in note.why


def test_a_take_over_stating_part_of_the_address_names_the_rest_it_drops() -> None:
    row, reading = _taken_routed(
        {"trusted": True, "addressing": {"cidrIp": "198.51.100.9"}}
    )
    assert cast("Row", row["addressing"])["type"] == "DHCP"
    names = set(_taken_note(reading).names)
    assert {"addressing.type", *(f"addressing.{a}" for a in _ADDRESS[1:])} <= names


def _v6_static_case() -> Case:
    case = _routed_case()
    static: Row = {"type": "STATIC", "cidrPrefix": 64, "netmask": None}
    theirs = _named(case.profile["routedInterfaces"], "GE3")["v6Detail"]
    theirs["addressing"] = {**static, "cidrIp": "2001:db8::1", "gateway": None}
    mine = _named(case.stored["routedInterfaces"], "GE3")["v6Detail"]
    mine["addressing"] = {**static, "cidrIp": "2001:db8:1::7", "gateway": None}
    return case


def test_a_take_over_stating_a_v6_field_names_the_v6_address_it_drops() -> None:
    row, reading = _taken_routed({"v6Detail": {"trusted": True}}, _v6_static_case())
    v6 = cast("Row", cast("Row", row["v6Detail"])["addressing"])
    assert (v6["type"], v6["cidrIp"]) == ("DHCP_STATELESS", None)
    names = set(_taken_note(reading).names)
    assert {"v6Detail.addressing.type", "v6Detail.addressing.cidrIp"} <= names


def test_a_take_over_stating_the_address_exactly_names_nothing_under_it() -> None:
    exact: Json = {
        "_exact": {"type": "STATIC", "cidrIp": "198.51.100.9", "cidrPrefix": 24}
    }
    row, reading = _taken_routed({"trusted": True, "addressing": exact})
    assert cast("Row", row["addressing"])["cidrIp"] == "198.51.100.9"
    names = _taken_note(reading).names
    assert not [n for n in names if n.startswith("addressing")]


def test_a_take_over_warning_names_moved_fields_and_dropped_values_apart() -> None:
    note = _taken_note(_taken_routed({"trusted": True})[1])
    assert note.why.count("starts it from its default") == 1
    moved, dropped = note.why.split("the edge's own values ")
    assert "addressing.type, pingResponse stop running the profile's values" in moved
    assert "addressing.cidrIp" not in moved
    assert dropped.startswith(", ".join(f"addressing.{a}" for a in _ADDRESS))
    assert "do not fit addressing.type DHCP" in dropped
    assert "pingResponse" not in dropped


def test_a_take_over_warning_without_a_profile_names_only_the_dropped_values() -> None:
    case = _routed_case()
    doc: Json = {"routedInterfaces": {"GE3": {"trusted": True}}}
    note = _taken_note(read_document(DS, doc, case.stored, ctx=Context(EDGE)))
    addresses = ", ".join(f"addressing.{a}" for a in _ADDRESS)
    assert note.why.startswith(
        "taking this item over starts it from its default, so the edge's own "
        f"values {addresses} do not fit addressing.type DHCP and would silently "
        "be dropped"
    )
    assert "stop running" not in note.why


def test_a_take_over_names_a_stated_address_its_addressing_type_does_not_use() -> None:
    row, reading = _taken_routed(
        {"trusted": True, "addressing": {"cidrIp": "198.51.100.9"}}
    )
    addressing = cast("Row", row["addressing"])
    assert (addressing["type"], addressing["cidrIp"]) == ("DHCP", "198.51.100.9")
    note = _taken_note(reading)
    assert "addressing.cidrIp" in note.names
    dropped, stated = note.why.split("the stated values ")
    assert "addressing.cidrIp" not in dropped
    assert stated.startswith("addressing.cidrIp do not fit addressing.type DHCP")
    assert "state the addressing.type" in stated


def test_a_take_over_stating_an_address_under_its_running_type_names_none() -> None:
    row, reading = _taken_routed(
        {"addressing": {"type": "STATIC", "cidrIp": "198.51.100.9"}}
    )
    assert cast("Row", row["addressing"])["cidrIp"] == "198.51.100.9"
    assert "the stated values" not in _taken_note(reading).why
