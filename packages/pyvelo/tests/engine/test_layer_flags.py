from typing import Final, Literal, cast

import pytest
import ui_bases
from pyvelo.client.models.configuration import DeviceSettingsData, QosData
from pyvelo.client.models.configuration.device_settings.routed_interface import (
    RoutedInterfaceAddressing,
    RoutedInterfaceGe,
)
from pyvelo.client.models.configuration.device_settings.segment import (
    DeviceSegment,
    SegmentBgp,
)
from pyvelo.client.models.configuration.qos.segment import QosSegment
from pyvelo.engine.configuration import edge_profile
from pyvelo.engine.diff import Add, Edit, Set, apply
from pyvelo.engine.document import (
    Context,
    DocumentError,
    changed,
    named,
    plan_edits,
    read_document,
    turn_on_flags,
)
from pyvelo.engine.json import ABSENT, Json, Value, copy_json, is_dict
from pyvelo.engine.layers import flag_fields, is_local, runs_with, writable
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.records import (
    FLAG_CONTRADICTS,
    FLAG_OFF_BESIDE_VALUES,
    MARKER_STATED,
    NOTHING_TO_INHERIT,
    PROFILE_NEEDED,
    PROFILE_NEEDED_TO_OVERRIDE,
)
from pyvelo.engine.schema import (
    Field,
    List,
    Map,
    Node,
    Object,
    node_objects,
    node_variants,
    schema_of,
)
from pyvelo.engine.stated import stated

from .document_support import profile_for

EDGE_DS = Scope(layer="edge", module="deviceSettings")
PROFILE_DS = Scope(layer="profile", module="deviceSettings")
DS = schema_of(DeviceSettingsData)
QOS = schema_of(QosData)


def routed_interface_fields() -> tuple[Object, str, Field]:
    obj = schema_of(RoutedInterfaceGe)
    (flag,) = flag_fields(obj)
    sibling = obj.field("advertise")
    return obj, flag.wire, sibling


type _Layer = Literal["profile", "edge"]
_MODEL: Final = "edge6X0"


def _seg(layer: _Layer = "edge", **sections: Json) -> dict[str, Json]:
    descriptor = {"segmentId": 0, "name": "S0", "type": "REGULAR"}
    entry = ui_bases.ui_segment_entry("deviceSettings", descriptor, layer=layer)
    entry.update(sections)
    return entry


def _ds(layer: _Layer = "edge", **root: Json) -> Json:
    data = ui_bases.ui_module("deviceSettings", [_seg(layer)], layer=layer)
    if layer == "profile" and "routedInterfaces" in root:
        root = dict(root)
        data["models"][_MODEL]["routedInterfaces"] = root.pop("routedInterfaces")
    for key, value in root.items():
        held = data.get(key)
        if isinstance(held, dict) and isinstance(value, dict):
            held.update(value)
        else:
            data[key] = value
    return data


def _nest(keys: tuple[str, ...], leaf: Json) -> Json:
    for key in reversed(keys):
        leaf = {key: leaf}
    return leaf


def _held(value: Json, where: tuple[str | int, ...]) -> Json:
    for step in where:
        if isinstance(step, int):
            assert isinstance(value, list)
            value = value[step]
        else:
            assert is_dict(value)
            value = value[step]
    return value


def _flag_sets(edits: tuple[Edit, ...]) -> list[Edit]:
    return [
        e for e in edits if e.path.steps and e.path.steps[-1] == FieldStep("override")
    ]


def _network(**held: Json) -> dict[str, Json]:
    return {"name": "v1", "vlanId": 1, **held}


_NAT_RULE: Final[Json] = {
    "type": "source",
    "insideCidrIp": "10.0.0.1",
    "insideCidrPrefix": 32,
    "insideNetmask": "255.255.255.255",
    "outsideCidrIp": "10.0.0.2",
    "outsideCidrPrefix": 32,
    "outsideNetmask": "255.255.255.255",
}

type _Marker = tuple[Json, tuple[str, ...], dict[str, Json], tuple[str | int, ...]]


def _section(
    layer: _Layer, wire: str, held: dict[str, Json], change: dict[str, Json]
) -> _Marker:
    seg = _seg(layer, **{wire: {**held, "override": False}})
    stored: Json = _ds(layer, segments=[seg])
    return stored, ("segments", "S0", wire), change, ("segments", 0, wire)


def _in_network(
    layer: _Layer, keys: tuple[str, ...], held: dict[str, Json], change: dict[str, Json]
) -> _Marker:
    inner = cast("Json", {**held, "override": False})
    network = cast("dict[str, Json]", _nest(keys, inner) if keys else inner)
    stored = _ds(layer, lan={"networks": [_network(**network)]})
    where = ("lan", "networks", 0, *keys)
    return stored, ("lan", "networks", "v1", *keys), change, where


def _cos_mapping(layer: _Layer) -> _Marker:
    descriptor = {"segmentId": 0, "name": "S0", "type": "REGULAR"}
    held = ui_bases.ui_segment_entry("QOS", descriptor)["cosMapping"]
    entry = ui_bases.ui_segment_entry("QOS", descriptor, layer=layer)
    entry["cosMapping"] = {**held, "override": False}
    stored: Json = ui_bases.ui_module("QOS", [entry], layer=layer)
    keys = ("segments", "S0", "cosMapping")
    return stored, keys, {"ls_input_type": "bandwidth"}, ("segments", 0, "cosMapping")


_COS: Final = "QOS segments.cosMapping"


def _module(marker: str) -> tuple[Object, str]:
    return (QOS, "QOS") if marker == _COS else (DS, "deviceSettings")


def _profile_of(marker: str) -> Value:
    _, module = _module(marker)
    if marker.startswith("lan.networks"):
        return edge_profile(module, _ds("profile"), _MODEL)
    return edge_profile(module, _markers("profile")[marker][0], _MODEL)


def _markers(layer: _Layer) -> dict[str, _Marker]:
    return {
        _COS: _cos_mapping(layer),
        "ntp": (
            _ds(layer, ntp={"enabled": False, "override": False}),
            ("ntp",),
            {"enabled": True},
            ("ntp",),
        ),
        "ntpServer": (
            _ds(layer, ntpServer={"enabled": False, "override": False}),
            ("ntpServer",),
            {"enabled": True},
            ("ntpServer",),
        ),
        "lan.managementTraffic": (
            _ds(
                layer,
                lan={
                    "managementTraffic": {"sourceInterface": "GE1", "override": False}
                },
            ),
            ("lan", "managementTraffic"),
            {"source_interface": "GE2"},
            ("lan", "managementTraffic"),
        ),
        "lan.interfaces wired": (
            _ds(
                layer,
                lan={
                    "interfaces": [
                        {"name": "GE1", "disabled": False, "override": False}
                    ]
                },
            ),
            ("lan", "interfaces", "GE1"),
            {"disabled": True},
            ("lan", "interfaces", 0),
        ),
        "lan.interfaces wireless": (
            _ds(
                layer,
                lan={
                    "interfaces": [
                        {"name": "WLAN1", "disabled": False, "override": False}
                    ]
                },
            ),
            ("lan", "interfaces", "WLAN1"),
            {"disabled": True},
            ("lan", "interfaces", 0),
        ),
        "lan.networks": _in_network(
            layer, (), {"advertise": False}, {"advertise": True}
        ),
        "lan.networks.dhcp": _in_network(
            layer, ("dhcp",), {"enabled": False}, {"enabled": True}
        ),
        "lan.networks.ospf": _in_network(
            layer, ("ospf",), {"enabled": False}, {"enabled": True}
        ),
        "lan.networks.v6Detail": _in_network(
            layer, ("v6Detail",), {"advertise": False}, {"advertise": True}
        ),
        "lan.networks.v6Detail.ospf": _in_network(
            layer, ("v6Detail", "ospf"), {"enabled": False}, {"enabled": True}
        ),
        "segments.bfd": _section(layer, "bfd", {"enabled": False}, {"enabled": True}),
        "segments.nat": _section(layer, "nat", {"rules": []}, {"rules": [_NAT_RULE]}),
        "segments.dns": _section(
            layer, "dns", {"sourceInterface": "GE1"}, {"source_interface": "GE2"}
        ),
        "segments.syslog": _section(
            layer, "syslog", {"enabled": False}, {"enabled": True}
        ),
        "segments.netflow": _section(layer, "netflow", {"version": 10}, {"version": 9}),
        "segments.ecmp": _section(
            layer, "ecmp", {"enabledForNSD": False}, {"enabled_for_nsd": True}
        ),
        "segments.multicast": _section(
            layer, "multicast", {"enabled": False}, {"enabled": True}
        ),
        "segments.handOffGateways": _section(
            layer, "handOffGateways", {"autoSelect": False}, {"auto_select": True}
        ),
        "segments.bgp": _section(layer, "bgp", {"enabled": False}, {"enabled": True}),
    }


MARKERS: Final = _markers("edge")
PROFILE_MARKERS: Final = _markers("profile")


def _read_and_apply(
    stored: Json,
    doc: Json,
    scope: Scope = EDGE_DS,
    profile: Value | None = None,
    root: Object = DS,
) -> tuple[tuple[Edit, ...], Json]:
    ctx = Context(scope) if profile is None else Context(scope, profile=profile)
    reading = read_document(root, doc, stored, ctx=ctx)
    edits = plan_edits(root, stored, reading, scope)
    return edits, apply(root, edits, stored, scope)


@pytest.mark.parametrize("marker", MARKERS)
def test_an_edge_change_sets_the_marker(marker: str) -> None:
    stored, keys, change, where = MARKERS[marker]
    root, module = _module(marker)
    edits, saved = _read_and_apply(
        stored, _nest(keys, change), Scope("edge", module), root=root
    )
    assert [e.path.steps[-1] for e in _flag_sets(edits)] != []
    held = _held(saved, where)
    assert is_dict(held)
    assert held["override"] is True


@pytest.mark.parametrize("marker", [m for m in MARKERS if m != "ntpServer"])
def test_an_edge_document_restating_the_object_leaves_the_marker(marker: str) -> None:
    stored, keys, change, where = MARKERS[marker]
    held = _held(stored, where)
    assert is_dict(held)
    same = {k: v for k, v in held.items() if k != "override" and k not in change}
    root, module = _module(marker)
    edits, _ = _read_and_apply(
        stored, _nest(keys, same), Scope("edge", module), root=root
    )
    assert _flag_sets(edits) == []


def test_restating_an_ntp_server_whose_group_inherits_takes_it_over() -> None:
    stored, keys, _, where = MARKERS["ntpServer"]
    edits, saved = _read_and_apply(stored, _nest(keys, {}))
    assert [e.path for e in _flag_sets(edits)] == [
        Path((FieldStep("ntpServer"), FieldStep("override")))
    ]
    held = _held(saved, where)
    assert is_dict(held)
    assert held["override"] is True


@pytest.mark.parametrize("layer", ["edge", "profile"])
@pytest.mark.parametrize("marker", MARKERS)
def test_a_stated_marker_is_refused(marker: str, layer: Layer) -> None:
    stored, keys, change, _ = _markers(layer)[marker]
    root, module = _module(marker)
    scope = Scope(layer=layer, module=module)
    doc = _nest(keys, {**change, "override": True})
    with pytest.raises(DocumentError) as raised:
        read_document(root, doc, stored, ctx=Context(scope))
    assert raised.value.rule == "marker_stated"
    assert raised.value.path.steps[-1] == FieldStep("override")


def test_a_profile_change_sets_no_marker() -> None:
    stored, keys, change, _ = PROFILE_MARKERS["lan.networks"]
    edits, _ = _read_and_apply(stored, _nest(keys, change), PROFILE_DS)
    assert edits != ()
    assert _flag_sets(edits) == []


_NEW_SEGMENT: Final[Json] = {
    "segment": {"name": "S0", "segment_id": 0},
    "cos_mapping": {"ls_input_type": "bandwidth"},
}


def _new_segment_doc(segment: Json) -> Json:
    return {"segments": [segment]}


def _segments(module: Json) -> list[Json]:
    assert is_dict(module)
    held = module["segments"]
    assert isinstance(held, list)
    return held


@pytest.mark.parametrize("cos_held", ["stored", "absent", "new segment"])
def test_a_profile_cos_mapping_write_holds_no_override(cos_held: str) -> None:
    held, keys, change, where = PROFILE_MARKERS[_COS]
    stored = copy_json(held)
    segment = _held(stored, where[:-1])
    assert is_dict(segment)
    doc = _nest(keys, change)
    if cos_held == "stored":
        cos = segment["cosMapping"]
        assert is_dict(cos)
        del cos["override"]
    elif cos_held == "absent":
        del segment["cosMapping"]
    else:
        _segments(stored).clear()
        doc = _new_segment_doc(_NEW_SEGMENT)
    scope = Scope("profile", "QOS")
    edits, saved = _read_and_apply(stored, doc, scope, root=QOS)
    assert edits != ()
    assert _flag_sets(edits) == []
    written = _held(saved, where)
    assert is_dict(written)
    assert written["lsInputType"] == "bandwidth"
    assert "override" not in written


@pytest.mark.parametrize("states_cos", [True, False], ids=["stated", "left out"])
def test_a_new_edge_segment_marks_its_cos_mapping_only_when_stated(
    *, states_cos: bool
) -> None:
    profile, _, _, where = PROFILE_MARKERS[_COS]
    stored = copy_json(MARKERS[_COS][0])
    _segments(stored).clear()
    segment = dict(_NEW_SEGMENT) if states_cos else {"segment": _NEW_SEGMENT["segment"]}
    _, saved = _read_and_apply(
        stored, _new_segment_doc(segment), Scope("edge", "QOS"), profile, root=QOS
    )
    held = _segments(saved)[0]
    assert is_dict(held)
    if states_cos:
        written = _held(saved, where)
        assert is_dict(written)
        assert written["override"] is True
    else:
        assert "cosMapping" not in held


def test_replacing_a_stored_profile_network_keeps_its_override() -> None:
    held = _network(cidrIp="10.0.0.1", override=False)
    stored = _ds("profile", lan={"networks": [held]})
    doc: Json = {
        "lan": {"networks": {"v1": {"_op": "replace", "vlan_id": 1, "name": "v1"}}}
    }
    _, saved = _read_and_apply(stored, doc, PROFILE_DS)
    assert is_dict(saved)
    lan = saved["lan"]
    assert is_dict(lan)
    networks = lan["networks"]
    assert isinstance(networks, list)
    network = networks[0]
    assert is_dict(network)
    assert network["override"] is False


def test_a_change_to_a_kept_network_path_leaves_its_marker() -> None:
    stored = _ds(lan={"networks": [_network(cidrIp="10.0.0.1", override=False)]})
    doc: Json = {"lan": {"networks": {"v1": {"cidr_ip": "10.0.0.2"}}}}
    edits, _ = _read_and_apply(stored, doc)
    assert edits != ()
    assert _flag_sets(edits) == []


@pytest.mark.parametrize(
    ("held", "change"),
    [
        ({"baseDhcpAddr": 13}, {"base_dhcp_address": 20}),
        ({"numDhcpAddr": 242}, {"dhcp_address_count": 100}),
        ({"staticReserved": 10}, {"static_reserved": 20}),
        ({"cost": 10}, {"cost": 20}),
    ],
)
def test_an_edge_local_network_value_leaves_an_inherited_network_inherited(
    held: dict[str, Json], change: dict[str, Json]
) -> None:
    stored = _ds(lan={"networks": [_network(**held, override=False)]})
    doc: Json = {"lan": {"networks": {"v1": change}}}
    edits, _ = _read_and_apply(stored, doc)
    assert edits != ()
    assert _flag_sets(edits) == []


def test_a_vlan_list_edit_leaves_an_inherited_network_inherited() -> None:
    port: Json = {"name": "GE2", "type": "wired", "vlanIds": [], "override": True}
    network = _network(interfaces=["GE1"], override=False)
    stored = _ds(lan={"networks": [network], "interfaces": [port]})
    doc: Json = {"lan": {"networks": {"v1": {"interfaces": ["GE1", "GE2"]}}}}
    edits, _ = _read_and_apply(stored, doc)
    assert edits != ()
    assert _flag_sets(edits) == []


def test_an_inherited_network_runs_the_profiles_v6_address() -> None:
    v6: dict[str, Json] = {"addressing": {"cidrIp": "fd00::1", "cidrPrefix": 64}}
    stored = _ds(lan={"networks": [_network(v6Detail=v6, override=False)]})
    doc: Json = {
        "lan": {"networks": {"v1": {"v6Detail": {"addressing": {"cidrIp": "fd00::2"}}}}}
    }
    edits, saved = _read_and_apply(stored, doc)
    network = _held(saved, ("lan", "networks", 0))
    assert is_dict(network)
    assert network["override"] is True
    assert _flag_sets(edits) != []


def test_a_network_description_change_takes_the_network_over() -> None:
    stored = _ds(lan={"networks": [_network(description="old", override=False)]})
    doc: Json = {"lan": {"networks": {"v1": {"description": "new"}}}}
    _, saved = _read_and_apply(stored, doc)
    network = _held(saved, ("lan", "networks", 0))
    assert is_dict(network)
    assert (network["description"], network["override"]) == ("new", True)


def test_making_lan_side_nat_local_sets_the_nat_marker() -> None:
    stored: Json = _ds(segments=[_seg(nat={"override": False, "rules": []})])
    doc: Json = {
        "segments": {"S0": {"nat": {"lan_side_nat": {"lan_to_lan_enabled": True}}}}
    }
    _, saved = _read_and_apply(stored, doc, profile=stored)
    nat = _held(saved, ("segments", 0, "nat"))
    assert is_dict(nat)
    assert nat["override"] is True
    assert nat["lanSideNat"] == {"lanToLanEnabled": True}


def test_a_change_under_a_nested_marker_sets_both_markers() -> None:
    stored, keys, change, _ = MARKERS["lan.networks.dhcp"]
    edits, saved = _read_and_apply(stored, _nest(keys, change))
    network = _held(saved, ("lan", "networks", 0))
    assert is_dict(network)
    dhcp = network["dhcp"]
    assert is_dict(dhcp)
    assert (network["override"], dhcp["override"]) == (True, True)
    assert len(_flag_sets(edits)) == 2


def _routed(layer: _Layer = "edge", **held: Json) -> dict[str, Json]:
    if layer == "profile":
        models = ui_bases.ui_module("deviceSettings")["models"]
        (row,) = [r for r in models[_MODEL]["routedInterfaces"] if r["name"] == "GE3"]
    else:
        row = ui_bases.ui_routed("GE3")
    return {**row, "segmentId": -1, "advertise": False, **held}


def _sub(**held: Json) -> dict[str, Json]:
    return {
        "subinterfaceId": 1,
        "subinterfaceType": "SUB_INTERFACE",
        "segmentId": -1,
        "advertise": False,
        "disabled": False,
        **held,
    }


type _Selector = tuple[Json, tuple[str, ...], dict[str, Json], dict[str, Json]]


def _selector_stored(*, flag: bool, layer: _Layer = "edge") -> dict[str, _Selector]:
    ge = _routed(
        layer, addressing={"type": "STATIC", "cidrIp": "10.0.0.1"}, override=flag
    )
    sub = _sub(override=flag)
    auth: Json = {
        "ref": "deviceSettings:authentication",
        "override": flag,
        "sourceInterface": "",
    }
    return {
        "routed parent": (
            _ds(layer, routedInterfaces=[ge]),
            ("routedInterfaces", "GE3"),
            {"advertise": True},
            {"addressing": {"cidr_ip": "10.0.0.2"}},
        ),
        "routed subinterface": (
            _ds(
                layer,
                routedInterfaces=[_routed(layer, override=True, subinterfaces=[sub])],
            ),
            ("routedInterfaces", "GE3", "subinterfaces", "1"),
            {"advertise": True},
            {"disabled": True},
        ),
        "lan.visibility": (
            _ds(layer, lan={"visibility": {"mode": "IP", "override": flag}}),
            ("lan", "visibility"),
            {"mode": "MAC"},
            {},
        ),
        "segments.edgeDirect": (
            _ds(
                layer,
                segments=[_seg(layer, edgeDirect={"enabled": False, "override": flag})],
            ),
            ("segments", "S0", "edgeDirect"),
            {"enabled": True},
            {},
        ),
        "zscaler.config": (
            _ds(layer, zscaler={"config": {"enabled": False, "override": flag}}),
            ("zscaler", "config"),
            {"enabled": True},
            {},
        ),
        "segments.css": (
            _ds(
                layer,
                segments=[
                    _seg(layer, css={"enabled": False, "override": flag, "sites": []})
                ],
            ),
            ("segments", "S0", "css"),
            {"enabled": True},
            {"sites": []},
        ),
        "segments.authentication": (
            _ds(layer, segments=[_seg(layer, authentication=auth)]),
            ("segments", "S0", "authentication"),
            {"sourceInterface": "GE3"},
            {},
        ),
    }


SELECTORS: Final = tuple(_selector_stored(flag=True))


def _without_flags(value: Json) -> Json:
    if is_dict(value):
        return {k: _without_flags(v) for k, v in value.items() if k != "override"}
    if isinstance(value, list):
        return [_without_flags(v) for v in value]
    return value


def _selector_case(selector: str, *, flag: bool) -> tuple[_Selector, Json]:
    case = _selector_stored(flag=flag)[selector]
    return case, _without_flags(case[0])


def _override_after(edits: tuple[Edit, ...]) -> list[Value]:
    return [e.after for e in _flag_sets(edits) if isinstance(e, Set)]


@pytest.mark.parametrize("selector", SELECTORS)
def test_an_edge_change_takes_an_inheriting_selector_object_over(selector: str) -> None:
    (stored, keys, change, _), profile = _selector_case(selector, flag=False)
    edits, _ = _read_and_apply(stored, _nest(keys, change), profile=profile)
    assert _override_after(edits) == [True]


@pytest.mark.parametrize("selector", SELECTORS)
def test_an_edge_change_keeps_a_local_selector_object_local(selector: str) -> None:
    (stored, keys, change, _), profile = _selector_case(selector, flag=True)
    edits, _ = _read_and_apply(stored, _nest(keys, change), profile=profile)
    assert edits != ()
    assert _flag_sets(edits) == []


@pytest.mark.parametrize("selector", SELECTORS)
def test_a_kept_change_leaves_a_selector_as_stored(selector: str) -> None:
    (stored, keys, _, kept), profile = _selector_case(selector, flag=False)
    edits, _ = _read_and_apply(stored, _nest(keys, kept), profile=profile)
    assert _flag_sets(edits) == []


@pytest.mark.parametrize("selector", SELECTORS)
def test_a_selector_stated_false_beside_a_change_is_refused(selector: str) -> None:
    (stored, keys, change, _), profile = _selector_case(selector, flag=True)
    doc = _nest(keys, {**change, "override": False})
    with pytest.raises(DocumentError) as raised:
        read_document(DS, doc, stored, ctx=Context(EDGE_DS, profile=profile))
    assert raised.value.rule == "flag_contradicts"
    assert raised.value.path.steps[-1] == FieldStep("override")
    removes = {"lan.visibility", "segments.authentication"}
    why = FLAG_OFF_BESIDE_VALUES if selector in removes else FLAG_CONTRADICTS
    assert raised.value.data == {"why": why}


def test_a_subinterface_added_to_an_inherited_parent_leaves_the_parent_flag() -> None:
    stored = _ds(routedInterfaces=[_routed(override=False)])
    profile = _ds("profile", routedInterfaces=[_routed("profile")])
    sub = {**_sub(), "_op": "add"}
    doc: Json = {"routedInterfaces": {"GE3": {"subinterfaces": {"1": sub}}}}
    edits, saved = _read_and_apply(stored, doc, profile=profile)
    parent = _held(saved, ("routedInterfaces", 0))
    assert is_dict(parent)
    assert parent["override"] is False
    subs = parent["subinterfaces"]
    assert isinstance(subs, list)
    (added,) = subs
    assert is_dict(added)
    assert added["override"] is True
    assert all(
        e.path.steps[-1] != FieldStep("override") or isinstance(e, Add) for e in edits
    )


def _replaced_parent(**sub: Json) -> tuple[Json, Json, Json]:
    stored = _ds(
        routedInterfaces=[_routed(override=True, subinterfaces=[_sub(override=False)])]
    )
    profile = _ds(
        "profile", routedInterfaces=[_routed("profile", subinterfaces=[_sub()])]
    )
    body = {"_op": "replace", **_routed(subinterfaces=[_sub(**sub)])}
    return stored, profile, {"routedInterfaces": {"GE3": body}}


def test_a_subinterface_restated_under_a_replaced_parent_keeps_its_flag() -> None:
    stored, profile, doc = _replaced_parent()
    edits, _ = _read_and_apply(stored, doc, profile=profile)
    assert _flag_sets(edits) == []


def test_a_subinterface_restated_as_exported_under_a_replaced_parent_is_no_change() -> (
    None
):
    stored, profile, doc = _replaced_parent(override=False)
    edits, _ = _read_and_apply(stored, doc, profile=profile)
    assert edits == ()


def test_a_new_subinterface_under_a_replaced_parent_is_created_with_its_flag_on() -> (
    None
):
    stored, profile, doc = _replaced_parent(subinterfaceId=2)
    _, saved = _read_and_apply(stored, doc, profile=profile)
    (sub,) = cast("list[Json]", _held(saved, ("routedInterfaces", 0, "subinterfaces")))
    assert is_dict(sub)
    assert (sub["subinterfaceId"], sub["override"]) == (2, True)


def test_a_changed_sibling_turns_the_flag_on() -> None:
    obj, flag, sibling = routed_interface_fields()
    before: Json = {flag: False, sibling.wire: False}
    after: dict[str, Json] = {flag: False, sibling.wire: True}
    assert turn_on_flags(obj, before, after, EDGE_DS)[flag] is True
    assert after[flag] is False


def test_an_unchanged_object_keeps_its_flag() -> None:
    obj, flag, sibling = routed_interface_fields()
    before: dict[str, Json] = {flag: False, sibling.wire: False}
    assert turn_on_flags(obj, before, dict(before), EDGE_DS) == before


def test_a_change_to_a_kept_path_keeps_the_flag() -> None:
    obj, flag, _ = routed_interface_fields()
    nested = obj.field("addressing")
    local = schema_of(RoutedInterfaceAddressing).field("cidr_ip").wire
    before: dict[str, Json] = {flag: False, nested.wire: {local: "10.0.0.1"}}
    after: dict[str, Json] = {flag: False, nested.wire: {local: "10.0.0.2"}}
    assert not changed(obj, before, after, EDGE_DS)
    assert turn_on_flags(obj, before, after, EDGE_DS) == after


def test_a_change_beside_a_kept_path_turns_the_flag_on() -> None:
    obj, flag, _ = routed_interface_fields()
    nested = obj.field("addressing")
    before: dict[str, Json] = {flag: False, nested.wire: {"type": "STATIC"}}
    after: dict[str, Json] = {flag: False, nested.wire: {"type": "DHCP"}}
    assert turn_on_flags(obj, before, after, EDGE_DS)[flag] is True


def test_a_change_compared_with_a_base_is_judged_against_the_base() -> None:
    obj, flag, sibling = routed_interface_fields()
    before: dict[str, Json] = {flag: False, sibling.wire: False}
    after: dict[str, Json] = {flag: False, sibling.wire: True}
    base: dict[str, Json] = {sibling.wire: True}
    assert turn_on_flags(obj, before, after, EDGE_DS, base=base) == after


def test_an_object_the_document_creates_turns_its_flags_on() -> None:
    obj, flag, sibling = routed_interface_fields()
    after: dict[str, Json] = {sibling.wire: False}
    assert turn_on_flags(obj, ABSENT, after, EDGE_DS)[flag] is True


def test_a_change_below_a_nested_object_turns_the_flag_on() -> None:
    obj, flag, _ = routed_interface_fields()
    nested = obj.field("multicast")
    before: dict[str, Json] = {flag: False, nested.wire: {"igmp": {"enabled": False}}}
    after: dict[str, Json] = {flag: False, nested.wire: {"igmp": {"enabled": True}}}
    assert turn_on_flags(obj, before, after, EDGE_DS)[flag] is True


def test_an_object_without_flags_is_returned_itself() -> None:
    obj = schema_of(RoutedInterfaceAddressing)
    after: dict[str, Json] = {"username": "b"}
    assert turn_on_flags(obj, {"username": "a"}, after, EDGE_DS) is after


def test_a_profile_document_turns_no_flag_on() -> None:
    obj, flag, sibling = routed_interface_fields()
    after: dict[str, Json] = {sibling.wire: True}
    assert turn_on_flags(obj, {sibling.wire: False}, after, PROFILE_DS) is after
    assert turn_on_flags(obj, ABSENT, after, PROFILE_DS) is after
    assert flag not in after


def test_an_added_edge_item_is_created_with_its_flag_on() -> None:
    document: Json = {
        "lan": {"networks": {"3": {"_op": "add", "name": "3", "segment_id": 0}}}
    }
    stored: Json = {"lan": {"networks": []}}
    value = read_document(DS, document, stored, ctx=Context(EDGE_DS)).value
    network = _held(value, ("lan", "networks", 0))
    assert is_dict(network)
    assert network["override"] is True


def test_a_profile_segment_given_bgp_sends_only_what_is_stated() -> None:
    seg0 = _seg("profile")
    seg1: Json = {"segment": {"segmentId": 1, "name": "S1", "type": "REGULAR"}}
    stored: Json = {"segments": [seg0, seg1]}
    doc: Json = {"segments": [{"segment": {"name": "S1"}, "bgp": {"enabled": False}}]}
    reading = read_document(DS, doc, stored, ctx=Context(PROFILE_DS))
    edits = plan_edits(DS, stored, reading, PROFILE_DS)
    assert stated(DS, doc, stored, PROFILE_DS).unheld(edits) == []
    segments = _held(reading.value, ("segments",))
    assert isinstance(segments, list)
    bgp = [s["bgp"] for s in segments if is_dict(s) and "bgp" in s]
    assert bgp != []
    assert all(is_dict(b) and "override" not in b for b in bgp)


def _network_read_twice(scope: Scope, stored: Json, network: Json) -> None:
    doc: Json = {"lan": {"_exact": {"networks": [network]}}}
    ctx = Context(scope, profile={"lan": {"networks": []}})
    first = read_document(DS, doc, stored, ctx=ctx)
    t = apply(DS, plan_edits(DS, stored, first, scope), stored, scope)
    again = read_document(DS, doc, t, ctx=ctx)
    assert plan_edits(DS, t, again, scope) == ()


_PROFILE_NETWORKS: Final[Json] = {
    "lan": {"networks": [{"name": "", "vlanId": 412, "segmentId": 0}]},
    "segments": [{"segment": {"segmentId": 0, "name": "Global Segment"}}],
}


def test_a_profile_network_replaced_by_a_list_value_reads_twice_alike() -> None:
    network: Json = {"name": "", "vlanId": 97, "segmentId": 0}
    _network_read_twice(PROFILE_DS, _PROFILE_NETWORKS, network)


def test_a_profile_network_replaced_with_its_flag_stated_is_refused() -> None:
    network: Json = {"name": "", "vlanId": 97, "segmentId": 0, "override": False}
    doc: Json = {"lan": {"_exact": {"networks": [network]}}}
    with pytest.raises(DocumentError) as raised:
        read_document(DS, doc, _PROFILE_NETWORKS, ctx=Context(PROFILE_DS))
    assert raised.value.rule == "marker_stated"


_EDGE_NETWORKS: Final[Json] = {"lan": {"networks": []}, "segments": []}


def test_an_edge_network_added_by_a_list_value_reads_twice_alike() -> None:
    network: Json = {"name": "", "vlanId": 0}
    doc: Json = {"lan": {"_exact": {"networks": [network]}}}
    first = read_document(DS, doc, _EDGE_NETWORKS, ctx=Context(EDGE_DS))
    (added,) = [
        e for e in plan_edits(DS, _EDGE_NETWORKS, first, EDGE_DS) if isinstance(e, Add)
    ]
    assert is_dict(added.item)
    assert added.item["override"] is True
    _network_read_twice(EDGE_DS, _EDGE_NETWORKS, network)


def test_an_edge_network_with_its_dhcp_override_stated_is_refused() -> None:
    dhcp: Json = {"leaseTimeSeconds": 22, "override": False}
    doc: Json = {
        "lan": {"_exact": {"networks": [{"name": "", "vlanId": 0, "dhcp": dhcp}]}}
    }
    with pytest.raises(DocumentError) as raised:
        read_document(DS, doc, _EDGE_NETWORKS, ctx=Context(EDGE_DS))
    assert raised.value.rule == "marker_stated"
    assert raised.value.path.steps[-2:] == (FieldStep("dhcp"), FieldStep("override"))


def test_an_edge_list_value_reproducing_a_stored_network_keeps_its_marker() -> None:
    stored = _ds(lan={"networks": [_network(advertise=False, override=False)]})
    doc: Json = {"lan": {"_exact": {"networks": [_network(advertise=False)]}}}
    edits, _ = _read_and_apply(stored, doc)
    assert _flag_sets(edits) == []


def qos_edge(cos_mapping: Json) -> Json:
    return {"segments": [{"segment": {"name": ""}, "cosMapping": cos_mapping}]}


EDGE_QOS = Scope("edge", "QOS")
COS_AT = Path((FieldStep("segments"), ItemStep(""), FieldStep("cosMapping")))


@pytest.mark.parametrize(
    "stated",
    [{"ls_input_type": "bandwidth", "override": False}, {"override": False}],
)
def test_a_stated_false_cos_mapping_override_is_refused(stated: Json) -> None:
    stored = qos_edge({"lsInputType": "weight", "override": False})
    document: Json = {"segments": [{"segment": {"name": ""}, "cos_mapping": stated}]}
    with pytest.raises(DocumentError) as raised:
        read_document(QOS, document, stored, ctx=Context(EDGE_QOS))
    at = COS_AT.child(FieldStep("override"))
    assert (raised.value.rule, raised.value.path) == ("marker_stated", at)
    assert raised.value.data == {"why": MARKER_STATED}


def test_a_stored_cos_mapping_flag_off_reads_as_the_edge_copy() -> None:
    held: Json = {"lsInputType": "bandwidth", "override": False}
    stored = qos_edge(held)
    cos = schema_of(QosSegment).field("cos_mapping")
    assert is_local(cos, held)
    profile: Json = {"lsInputType": "weight"}
    assert runs_with(cos, held, profile, EDGE_QOS) == held
    exported = named(QOS, stored, EDGE_QOS, profile=profile_for(EDGE_QOS))
    assert exported == {
        "_form": "complete",
        "segments": [
            {"segment": {"name": ""}, "cos_mapping": {"ls_input_type": "bandwidth"}}
        ],
    }


def test_the_export_states_no_flag() -> None:
    stored: Json = {
        "segments": [{"segment": {"name": ""}, "ecmp": {"override": False}}]
    }
    exported = named(DS, stored, EDGE_DS, profile=profile_for(EDGE_DS))
    assert exported == {
        "_form": "complete",
        "segments": [{"segment": {"name": ""}, "ecmp": {}}],
    }


def test_an_edited_export_converges_after_one_apply() -> None:
    root = QOS
    stored = qos_edge({"lsInputType": "weight", "override": False})
    ctx = Context(EDGE_QOS, profile=profile_for(EDGE_QOS))
    document = named(root, stored, EDGE_QOS, profile=ctx.profile)
    assert document == {
        "_form": "complete",
        "segments": [{"segment": {"name": ""}, "cos_mapping": {}}],
    }
    edited: Json = {
        "segments": [
            {"segment": {"name": ""}, "cos_mapping": {"ls_input_type": "bandwidth"}}
        ]
    }
    first = read_document(root, edited, stored, ctx=ctx)
    saved = apply(root, plan_edits(root, stored, first, EDGE_QOS), stored, EDGE_QOS)
    assert saved == qos_edge({"lsInputType": "bandwidth", "override": True})
    again = read_document(root, edited, saved, ctx=ctx)
    assert plan_edits(root, saved, again, EDGE_QOS) == ()


def test_null_inherits_an_edge_object_that_runs_by_its_presence() -> None:
    root = QOS
    stored = qos_edge({"lsInputType": "weight", "override": False})
    document: Json = {"segments": {'""': {"cos_mapping": None}}}
    value = read_document(root, document, stored, ctx=Context(EDGE_QOS)).value
    assert value == {"segments": [{"segment": {"name": ""}}]}


def test_an_object_a_field_builds_builds_no_default_it_declares_none_for() -> None:
    root = schema_of(DeviceSegment)
    bgp = root.field("bgp")
    is_edge = schema_of(SegmentBgp).field("is_edge")
    value = read_document(root, {"bgp": {"enabled": True}}, {}, ctx=Context(PROFILE_DS))
    assert is_dict(value.value)
    built = value.value[bgp.wire]
    assert is_dict(built)
    assert is_edge.wire not in built


@pytest.mark.parametrize("layer", ["edge", "profile"])
def test_an_exact_object_equal_to_what_is_stored_is_no_change(layer: Layer) -> None:
    scope = Scope(layer=layer, module="deviceSettings")
    stored: Json = {"ntp": {"enabled": True, "override": False}}
    doc: Json = {"ntp": {"_exact": {"enabled": True}}}
    reading = read_document(DS, doc, stored, ctx=Context(scope))
    assert plan_edits(DS, stored, reading, scope) == ()


@pytest.mark.parametrize("layer", ["edge", "profile"])
def test_an_exact_object_that_drops_a_compared_field_changes_it(layer: Layer) -> None:
    scope = Scope(layer=layer, module="deviceSettings")
    stored: Json = {"ntp": {"enabled": True, "override": False}}
    doc: Json = {"ntp": {"_exact": {"enabled": False}}}
    profile: Json = {"ntp": {"enabled": True}}
    ctx = Context(scope, profile=profile if layer == "edge" else ABSENT)
    reading = read_document(DS, doc, stored, ctx=ctx)
    edits = plan_edits(DS, stored, reading, scope)
    at = Path((FieldStep("ntp"), FieldStep("enabled")))
    assert any(e.path == at for e in edits)


def _exported_at(exported: Json, where: tuple[str | int, ...], node: Node = DS) -> Json:
    for step in where:
        if isinstance(step, int):
            assert isinstance(exported, list)
            (listed,) = [v for v in node_variants(node) if isinstance(v, List)]
            exported, node = exported[step], listed.item
        else:
            assert is_dict(exported)
            found = [f for o in node_objects(node) if (f := o.by_key(step))]
            exported, node = exported[found[0].attr], found[0].node
    return exported


def _writable_at(where: tuple[str | int, ...], layer: Layer, root: Node = DS) -> bool:
    node: Node = root
    for step in where:
        if isinstance(step, int):
            (listed,) = [v for v in node_variants(node) if isinstance(v, List)]
            node = listed.item
            continue
        (found,) = [f for o in node_objects(node) if (f := o.by_key(step))]
        if not writable(found, layer):
            return False
        node = found.node
    return True


def _states(exported: Json, where: tuple[str | int, ...], root: Node = DS) -> bool:
    try:
        _ = _exported_at(exported, where, root)
    except KeyError:
        return False
    return True


def _changed_at(
    stored: Json,
    where: tuple[str | int, ...],
    change: dict[str, Json],
    root: Node = DS,
) -> Json:
    changed = copy_json(stored)
    held, node = changed, root
    for step in where:
        if isinstance(step, int):
            assert isinstance(held, list)
            (listed,) = [v for v in node_variants(node) if isinstance(v, List)]
            held, node = held[step], listed.item
        else:
            assert is_dict(held)
            found = [f for o in node_objects(node) if (f := o.by_key(step))]
            held, node = held[found[0].wire], found[0].node
    assert is_dict(held)
    for key, value in change.items():
        found = [f for o in node_objects(node) if (f := o.by_key(key))]
        held[found[0].wire] = copy_json(value)
    return changed


@pytest.mark.parametrize("layer", ["edge", "profile"])
@pytest.mark.parametrize("marker", MARKERS)
def test_an_export_holds_no_marker(marker: str, layer: Layer) -> None:
    held, _, change, where = _markers(layer)[marker]
    if layer == "edge" and marker.startswith("lan.networks."):
        held = _changed_at(held, ("lan", "networks", 0), {"override": True})
    root, module = _module(marker)
    scope = Scope(layer=layer, module=module)
    profile = _profile_of(marker) if layer == "edge" else ABSENT
    stating = [
        exported
        for stored in (held, _changed_at(held, where, change, root))
        if _states(exported := named(root, stored, scope, profile=profile), where, root)
    ]
    assert stating or not _writable_at(where, layer, root)
    for exported in stating:
        found = _exported_at(exported, where, root)
        assert is_dict(found)
        assert "override" not in found


SELECTOR_AT: Final[dict[str, tuple[str | int, ...]]] = {
    "routed parent": ("routedInterfaces", 0),
    "routed subinterface": ("routedInterfaces", 0, "subinterfaces", 0),
    "lan.visibility": ("lan", "visibility"),
    "segments.edgeDirect": ("segments", 0, "edgeDirect"),
    "zscaler.config": ("zscaler", "config"),
    "segments.css": ("segments", 0, "css"),
    "segments.authentication": ("segments", 0, "authentication"),
}


@pytest.mark.parametrize("selector", SELECTORS)
def test_a_profile_export_holds_the_selector(selector: str) -> None:
    stored, _, _, _ = _selector_stored(flag=True, layer="profile")[selector]
    exported = named(DS, stored, PROFILE_DS)
    where = SELECTOR_AT[selector]
    if where[0] == "routedInterfaces":
        models = DS.field("models").node
        assert isinstance(models, Map)
        assert is_dict(exported)
        block = exported["models"]
        assert is_dict(block)
        held = _exported_at(block[_MODEL], where, models.value)
    else:
        held = _exported_at(exported, where)
    assert is_dict(held)
    assert "override" in held


@pytest.mark.parametrize("marker", MARKERS)
def test_a_profile_export_read_back_plans_nothing(marker: str) -> None:
    stored, _, _, _ = PROFILE_MARKERS[marker]
    root, module = _module(marker)
    scope = Scope("profile", module)
    exported = named(root, stored, scope)
    reading = read_document(root, exported, stored, ctx=Context(scope))
    assert plan_edits(root, stored, reading, scope) == ()


@pytest.mark.parametrize("selector", SELECTORS)
def test_a_profile_export_of_a_selector_read_back_plans_nothing(selector: str) -> None:
    stored, _, _, _ = _selector_stored(flag=False, layer="profile")[selector]
    exported = named(DS, stored, PROFILE_DS)
    reading = read_document(DS, exported, stored, ctx=Context(PROFILE_DS))
    assert plan_edits(DS, stored, reading, PROFILE_DS) == ()


@pytest.mark.parametrize("marker", MARKERS)
def test_the_places_of_a_change_include_its_marker(marker: str) -> None:
    stored, keys, change, _ = MARKERS[marker]
    root, module = _module(marker)
    scope = Scope("edge", module)
    doc = _nest(keys, change)
    reading = read_document(root, doc, stored, ctx=Context(scope))
    edits = plan_edits(root, stored, reading, scope)
    flags = _flag_sets(edits)
    assert flags != []
    found = stated(root, doc, stored, scope)
    assert all(found.holds(flag) for flag in flags)


def _overridden_network() -> tuple[Json, Json]:
    edge = _network(
        override=True,
        description="edge",
        cost=30,
        cidrIp="10.0.0.1",
        baseDhcpAddr=50,
        advertise=False,
        dhcp={"enabled": True, "leaseTimeSeconds": 600, "override": True},
        ospf={"enabled": False, "override": True},
    )
    profile = _network(
        override=False,
        description="profile",
        cost=10,
        cidrIp="10.9.0.1",
        baseDhcpAddr=13,
        advertise=True,
        dhcp={"enabled": True, "leaseTimeSeconds": 86400},
        ospf={"enabled": False},
    )
    return _ds(lan={"networks": [edge]}), _ds("profile", lan={"networks": [profile]})


def _inherited_network(**edge: Json) -> tuple[Json, Json]:
    held: dict[str, Json] = {
        "override": False,
        "advertise": True,
        "dhcp": {"enabled": True, "override": False},
        "ospf": {"enabled": False, "override": False},
    }
    stored = _ds(lan={"networks": [_network(**{**held, **edge})]})
    bound = {k: v for k, v in edge.items() if k == "bindEdgeAddress"}
    return stored, _ds("profile", lan={"networks": [_network(**held, **bound)]})


def _nested_flags(saved: Json) -> tuple[Json, Json, Json]:
    network = _held(saved, ("lan", "networks", 0))
    assert is_dict(network)
    dhcp, ospf = network["dhcp"], network["ospf"]
    assert is_dict(dhcp)
    assert is_dict(ospf)
    return network["override"], dhcp["override"], ospf["override"]


@pytest.mark.parametrize(
    ("edge", "change", "flags"),
    [
        ({}, {"advertise": False}, (True, True, True)),
        ({}, {"dhcp": {"leaseTimeSeconds": 600}}, (True, True, True)),
        ({}, {"advertise": False, "disableV4": True}, (True, False, False)),
        (
            {"dhcp": {"enabled": True, "override": True}},
            {"cidrIp": "10.0.0.9"},
            (False, True, False),
        ),
        (
            {"dhcp": {"enabled": True, "override": True}},
            {"disableV4": True},
            (True, False, False),
        ),
    ],
    ids=["root change", "dhcp change", "ipv4 off", "kept change", "flag change"],
)
def test_a_written_network_derives_its_nested_ipv4_flags_from_its_root(
    edge: dict[str, Json], change: dict[str, Json], flags: tuple[bool, ...]
) -> None:
    stored, profile = _inherited_network(**edge)
    doc: Json = {"lan": {"networks": {"v1": change}}}
    _, saved = _read_and_apply(stored, doc, profile=profile)
    assert _nested_flags(saved) == flags


@pytest.mark.parametrize(
    ("edge", "change", "flags"),
    [
        ({}, {"cidrIp": "10.0.0.9"}, (ABSENT, ABSENT)),
        ({}, {"advertise": False}, (True, True)),
        ({}, {"disableV4": True}, (False, False)),
        ({"override": True}, {"dhcp": {"leaseTimeSeconds": 600}}, (True, ABSENT)),
    ],
    ids=["kept change", "root turned on", "ipv4 off", "dhcp change"],
)
def test_a_written_network_writes_a_nested_flag_it_lacks_when_its_root_or_it_changes(
    edge: dict[str, Json], change: dict[str, Json], flags: tuple[Value, Value]
) -> None:
    held: Json = _network(dhcp={"enabled": True}, ospf={"enabled": False}, **edge)
    stored = _ds(lan={"networks": [held]})
    doc: Json = {"lan": {"networks": {"v1": change}}}
    _, saved = _read_and_apply(stored, doc)
    network = _held(saved, ("lan", "networks", 0))
    assert is_dict(network)
    dhcp, ospf = network["dhcp"], network["ospf"]
    assert is_dict(dhcp)
    assert is_dict(ospf)
    assert (dhcp.get("override", ABSENT), ospf.get("override", ABSENT)) == flags


@pytest.mark.parametrize(
    "change", [{"disableV4": True}, {"advertise": False}], ids=["ipv4 off", "root"]
)
def test_the_nested_flags_a_root_flag_change_writes_are_held_by_the_document(
    change: dict[str, Json],
) -> None:
    held: Json = _network(dhcp={"enabled": True}, ospf={"enabled": False})
    stored = _ds(lan={"networks": [held]})
    doc: Json = {"lan": {"networks": {"v1": change}}}
    edits, _ = _read_and_apply(stored, doc)
    assert stated(DS, doc, stored, EDGE_DS).unheld(edits) == []


@pytest.mark.parametrize(
    "change",
    [{"advertise": False}, {"name": "old", "advertise": False}],
    ids=["unstated", "stale restated"],
)
def test_a_write_to_an_edge_network_keeps_its_stale_stored_name(
    change: dict[str, Json],
) -> None:
    stored, profile = _inherited_network(override=True, name="old")
    doc: Json = {"lan": {"networks": {"1": change}}}
    _, saved = _read_and_apply(stored, doc, profile=profile)
    network = _held(saved, ("lan", "networks", 0))
    assert is_dict(network)
    assert network["name"] == "old"
    again, _ = _read_and_apply(saved, doc, profile=profile)
    assert again == ()


def test_an_edge_network_restating_its_stale_stored_name_is_no_change() -> None:
    stored, profile = _inherited_network(override=True, name="old")
    doc: Json = {"lan": {"networks": {"1": {"name": "old"}}}}
    edits, _ = _read_and_apply(stored, doc, profile=profile)
    assert edits == ()


def test_an_edge_network_name_other_than_its_stored_or_profiles_is_refused() -> None:
    stored, profile = _inherited_network(override=True, name="old")
    doc: Json = {"lan": {"networks": {"1": {"name": "mine"}}}}
    with pytest.raises(DocumentError) as raised:
        _read_and_apply(stored, doc, profile=profile)
    assert raised.value.rule == "profile_refreshes"


def test_an_edge_network_name_other_than_its_profiles_is_refused() -> None:
    stored, profile = _inherited_network(override=True)
    doc: Json = {"lan": {"networks": {"v1": {"name": "mine"}}}}
    with pytest.raises(DocumentError) as raised:
        _read_and_apply(stored, doc, profile=profile)
    assert raised.value.rule == "profile_refreshes"


@pytest.mark.parametrize(
    ("binding", "flags"),
    [({}, (False, False, False)), ({"bindEdgeAddress": True}, (True, True, True))],
    ids=["unbound", "bound"],
)
def test_an_edge_network_address_takes_it_over_only_when_its_profile_binds(
    binding: dict[str, Json], flags: tuple[bool, ...]
) -> None:
    stored, _ = _inherited_network()
    _, profile = _inherited_network(**binding)
    doc: Json = {"lan": {"networks": {"v1": {"cidrIp": "10.0.0.9"}}}}
    _, saved = _read_and_apply(stored, doc, profile=profile)
    assert _nested_flags(saved) == flags


def test_a_network_stated_inheriting_writes_the_unoverride_form() -> None:
    stored, profile = _overridden_network()
    doc: Json = {"lan": {"networks": {"v1": {"override": False}}}}
    _, saved = _read_and_apply(stored, doc, profile=profile)
    network = _held(saved, ("lan", "networks", 0))
    assert is_dict(network)
    dhcp, ospf = network["dhcp"], network["ospf"]
    assert is_dict(dhcp)
    assert is_dict(ospf)
    assert (network["override"], dhcp["override"], ospf["override"]) == (
        False,
        False,
        False,
    )
    assert (network["description"], network["advertise"]) == ("profile", True)
    assert dhcp["leaseTimeSeconds"] == 86400
    assert (network["cost"], network["cidrIp"], network["baseDhcpAddr"]) == (
        30,
        "10.0.0.1",
        50,
    )


def test_a_network_stated_inheriting_takes_its_stated_kept_values() -> None:
    stored, profile = _overridden_network()
    doc: Json = {"lan": {"networks": {"v1": {"override": False, "baseDhcpAddr": 60}}}}
    _, saved = _read_and_apply(stored, doc, profile=profile)
    network = _held(saved, ("lan", "networks", 0))
    assert is_dict(network)
    assert (network["override"], network["baseDhcpAddr"]) == (False, 60)
    assert network["description"] == "profile"


def test_a_network_stated_inheriting_beside_a_value_it_does_not_keep_is_refused() -> (
    None
):
    stored, profile = _overridden_network()
    doc: Json = {
        "lan": {"networks": {"v1": {"override": False, "description": "other"}}}
    }
    with pytest.raises(DocumentError) as raised:
        read_document(DS, doc, stored, ctx=Context(EDGE_DS, profile=profile))
    assert raised.value.rule == "flag_contradicts"
    assert raised.value.path.steps[-1] == FieldStep("override")
    assert raised.value.data == {"why": FLAG_OFF_BESIDE_VALUES}


def test_a_network_stated_inheriting_without_its_profile_is_refused() -> None:
    stored, _ = _overridden_network()
    doc: Json = {"lan": {"networks": {"v1": {"override": False}}}}
    with pytest.raises(DocumentError) as raised:
        read_document(DS, doc, stored, ctx=Context(EDGE_DS))
    assert raised.value.rule == "profile_needed"
    assert raised.value.data == {"why": PROFILE_NEEDED}


def test_an_edge_only_network_stated_inheriting_has_nothing_to_inherit() -> None:
    stored, _ = _overridden_network()
    profile = _ds("profile", lan={"networks": []})
    doc: Json = {"lan": {"networks": {"v1": {"override": False}}}}
    with pytest.raises(DocumentError) as raised:
        read_document(DS, doc, stored, ctx=Context(EDGE_DS, profile=profile))
    assert raised.value.rule == "nothing_to_inherit"
    assert raised.value.data == {"why": NOTHING_TO_INHERIT}
    assert raised.value.path.steps[-1] == FieldStep("override")


def test_a_network_stated_inheriting_as_stored_is_no_change() -> None:
    stored, profile = _overridden_network()
    doc: Json = {"lan": {"networks": {"v1": {"override": False}}}}
    _, saved = _read_and_apply(stored, doc, profile=profile)
    edits, _ = _read_and_apply(saved, doc, profile=profile)
    assert edits == ()


_CSS_CONFIG: Final[dict[str, Json]] = {
    "encryptionAlgorithm": "none",
    "authenticationAlgorithm": "SHA_1",
}


@pytest.mark.parametrize(
    ("stored_section", "doc_section", "path"),
    [
        (
            {"override": False, "config": {**_CSS_CONFIG, "IPSECPROP": {}}},
            {"config": _CSS_CONFIG},
            ("segments", "S0", "css"),
        ),
        (
            {"override": False, "providers": []},
            {"override": True},
            ("segments", "S0", "edgeDirect"),
        ),
    ],
)
def test_a_partial_edit_taking_over_a_section_without_the_profile_is_refused(
    stored_section: dict[str, Json], doc_section: dict[str, Json], path: tuple[str, ...]
) -> None:
    section = path[-1]
    stored: Json = {
        "segments": [
            {"segment": {"name": "S0", "type": "REGULAR"}, section: stored_section}
        ]
    }
    doc: Json = {"segments": {"S0": {section: doc_section}}}
    with pytest.raises(DocumentError) as raised:
        read_document(DS, doc, stored, ctx=Context(EDGE_DS))
    assert raised.value.rule == "profile_needed"
    assert raised.value.data == {"why": PROFILE_NEEDED_TO_OVERRIDE}
    assert raised.value.path == Path(
        (FieldStep("segments"), ItemStep("S0"), FieldStep(section))
    )


def test_a_partial_take_over_without_the_profile_starts_from_its_default() -> None:
    doc: Json = {"zscaler": {"config_": {"cloud": "1"}}}
    reading = read_document(DS, doc, {"lan": {}, "segments": []}, ctx=Context(EDGE_DS))
    zscaler = reading.value["zscaler"] if is_dict(reading.value) else None
    assert is_dict(zscaler)
    assert zscaler["config"] == {
        "override": True,
        "enabled": False,
        "vendor": "zscaler",
        "cloud": "1",
        "provider": {"ref": None, "logicalId": None},
        "location": {"name": None},
        "subLocations": [],
    }


def test_a_partial_edit_over_a_section_its_profile_lacks_starts_from_defaults() -> None:
    doc: Json = {"zscaler": {"config_": {"cloud": "1"}}}
    reading = read_document(
        DS, doc, {"lan": {}, "segments": []}, ctx=Context(EDGE_DS, profile={})
    )
    zscaler = reading.value["zscaler"] if is_dict(reading.value) else None
    assert is_dict(zscaler)
    config = zscaler["config"]
    assert is_dict(config)
    assert config["cloud"] == "1"


def _inheriting_network() -> tuple[Json, Json]:
    stored, profile = _overridden_network()
    doc: Json = {"lan": {"networks": {"v1": {"override": False}}}}
    _, saved = _read_and_apply(stored, doc, profile=profile)
    return saved, profile


def test_an_inheriting_network_exports_its_inherit_statement() -> None:
    saved, profile = _inheriting_network()
    exported = named(DS, saved, EDGE_DS, profile=profile)
    assert _held(exported, ("lan", "networks", 0)) == {
        "vlan_id": 1,
        "cidr_ip": "10.0.0.1",
        "base_dhcp_address": 50,
        "cost": 30,
        "override": False,
    }


def test_an_inheriting_network_export_reads_back_as_no_change() -> None:
    saved, profile = _inheriting_network()
    exported = named(DS, saved, EDGE_DS, profile=profile)
    edits, _ = _read_and_apply(saved, exported, profile=profile)
    assert edits == ()


def _profile_without_the_network() -> Value:
    return edge_profile("deviceSettings", _ds("profile", lan={"networks": []}), _MODEL)


def test_an_inheriting_network_exports_its_edge_values_when_its_profile_lacks_it() -> (
    None
):
    saved, _ = _inheriting_network()
    exported = named(DS, saved, EDGE_DS, profile=_profile_without_the_network())
    assert _held(exported, ("lan", "networks", 0)) == {
        "vlan_id": 1,
        "cidr_ip": "10.0.0.1",
        "base_dhcp_address": 50,
        "cost": 30,
    }


def test_an_inheriting_network_exported_when_its_profile_lacks_it_reads_back_as_no_change() -> (  # noqa: E501 (a long test name)
    None
):
    saved, _ = _inheriting_network()
    profile = _profile_without_the_network()
    exported = named(DS, saved, EDGE_DS, profile=profile)
    edits, _ = _read_and_apply(saved, exported, profile=profile)
    assert edits == ()


def test_a_network_differing_from_its_unoverride_form_exports_its_key_and_edge_values() -> (  # noqa: E501 (a long test name)
    None
):
    saved, profile = _inheriting_network()
    network = _held(saved, ("lan", "networks", 0))
    assert is_dict(network)
    network["advertise"] = False
    exported = named(DS, saved, EDGE_DS, profile=profile)
    held = _held(exported, ("lan", "networks", 0))
    assert is_dict(held)
    assert "advertise" not in held
    edits, _ = _read_and_apply(saved, exported, profile=profile)
    assert edits == ()


def _new_network_marker(
    scope: Scope, network: dict[str, Json], wire: str, *, complete: bool
) -> Value:
    doc: dict[str, Json] = {"lan": {"networks": [network]}}
    if complete:
        doc["_form"] = "complete"
    stored: Json = {"lan": {"networks": []}}
    read = read_document(DS, doc, stored, ctx=Context(scope)).value
    found = _held(read, ("lan", "networks", 0, wire))
    return found.get("override", ABSENT) if is_dict(found) else ABSENT


@pytest.mark.parametrize("layer", ["profile", "edge"])
@pytest.mark.parametrize("wire", ["ospf", "dhcp", "v6Detail"])
def test_a_new_networks_section_markers_read_alike_in_any_form(
    layer: Layer, wire: str
) -> None:
    scope = Scope(layer=layer, module="deviceSettings")
    plain: dict[str, Json] = {"name": "a", "vlan_id": 3}
    stated: dict[str, Json] = {**plain, wire: {}}
    found = [
        _new_network_marker(scope, stated, wire, complete=False),
        _new_network_marker(scope, stated, wire, complete=True),
        _new_network_marker(scope, plain, wire, complete=True),
    ]
    want: Value = True if layer == "edge" else ABSENT
    assert found == [want, want, want]


@pytest.mark.parametrize("wire", ["ospf", "dhcp"])
def test_a_new_edge_networks_derived_markers_read_alike_in_any_form(wire: str) -> None:
    plain: dict[str, Json] = {"name": "a", "vlan_id": 3, "disableV4": True}
    stated: dict[str, Json] = {**plain, wire: {}}
    found = [
        _new_network_marker(EDGE_DS, stated, wire, complete=False),
        _new_network_marker(EDGE_DS, stated, wire, complete=True),
        _new_network_marker(EDGE_DS, plain, wire, complete=True),
    ]
    assert found == [False, False, False]


def _replaced_network(ospf: dict[str, Json], stored_ospf: dict[str, Json]) -> Json:
    stored: Json = {
        "lan": {"networks": [{"name": "a", "vlanId": 3, "ospf": stored_ospf}]}
    }
    doc: Json = {
        "lan": {
            "networks": {
                "3": {"_op": "replace", "name": "a", "vlan_id": 3, "ospf": ospf}
            }
        }
    }
    scope = Scope(layer="profile", module="deviceSettings")
    read = read_document(DS, doc, stored, ctx=Context(scope)).value
    return _held(read, ("lan", "networks", 0, "ospf"))


def test_a_replace_restating_a_stored_network_adds_no_marker() -> None:
    stored_ospf: dict[str, Json] = {"enabled": False}
    assert _replaced_network({"enabled": False}, stored_ospf) == stored_ospf


def test_a_replace_changing_a_field_keeps_the_stored_markers() -> None:
    stored_ospf: dict[str, Json] = {"enabled": False, "override": False}
    read = _replaced_network({"enabled": True}, stored_ospf)
    assert read == {"enabled": True, "override": False}
