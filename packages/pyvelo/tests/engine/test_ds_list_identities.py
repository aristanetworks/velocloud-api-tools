from typing import Final

import pytest
from pyvelo.client.models.configuration.device_settings.root import DeviceSettingsData
from pyvelo.engine.annotations import MostItems
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.diff import Add, Edit
from pyvelo.engine.document import Context, DocumentError, plan_edits, read_document
from pyvelo.engine.export import named
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json
from pyvelo.engine.paths import AtStep
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.schema import (
    ByValue,
    Identity,
    Keyed,
    List,
    Map,
    Node,
    Object,
    Positional,
    Tuple,
    Union,
    schema_of,
)

from .document_support import profile_for
from .test_ds_rules import (
    Raw,
    _ds,  # pyright: ignore[reportPrivateUsage]
    _judged,  # pyright: ignore[reportPrivateUsage]
    _repair_rules,  # pyright: ignore[reportPrivateUsage]
    _seg,  # pyright: ignore[reportPrivateUsage]
)

DS: Final = schema_of(DeviceSettingsData)


def _lists(
    node: Node, path: str, seen: frozenset[type], out: dict[str, set[Identity]]
) -> None:
    match node:
        case Object():
            if node.cls in seen:
                return
            for f in node.fields:
                _lists(
                    f.node,
                    f"{path}.{f.wire}" if path else f.wire,
                    seen | {node.cls},
                    out,
                )
        case List():
            out.setdefault(path, set()).add(node.identity)
            _lists(node.item, f"{path}[]", seen, out)
        case Map():
            _lists(node.value, f"{path}{{}}", seen, out)
        case Tuple():
            for i, n in enumerate(node.items):
                _lists(n, f"{path}({i})", seen, out)
        case Union():
            for v in node.variants:
                _lists(v, path, seen, out)
        case _:
            return


def _identities() -> dict[str, set[Identity]]:
    found: dict[str, set[Identity]] = {}
    _lists(DS, "", frozenset(), found)
    return found


ALL: Final = _identities()


def _ending(suffix: str) -> list[str]:
    found = [path for path in ALL if path == suffix or path.endswith(f".{suffix}")]
    assert found, suffix
    return found


def _keys(identities: set[Identity]) -> set[tuple[str, ...]]:
    return {i.key for i in identities if isinstance(i, Keyed)}


KEYED: Final = [
    ("subinterfaces", ("subinterface_id",), 2),
    ("dhcp.options", ("option",), 1),
    ("dhcpServer.options", ("option",), 9),
    ("prefixDelegation.pdlist", ("pool_name",), 5),
    ("radiusAuthentication.macBypass", ("address",), 3),
    ("secondaryIp", ("addressing.cidr_ip", "addressing.cidr_prefix"), 1),
    ("ntpServer.keys", ("key_number",), 1),
    ("radioSettings.radios", ("radio_id",), 1),
    ("edgeDirect.providers", ("logical_id",), 1),
    ("rp.staticGroups", ("rp_address",), 1),
    ("ospf.aggregation", ("prefix", "prefix_length"), 1),
    ("ospf.v6Detail.aggregation", ("prefix", "prefix_length"), 1),
    ("bgp.networks", ("cidr_ip", "prefix_length"), 1),
    ("bgp.v6Detail.networks", ("cidr_ip", "prefix_length"), 1),
    ("css.sites", ("logical_id",), 1),
    ("snmpv3.users", ("name",), 1),
]


@pytest.mark.parametrize(("suffix", "key", "places"), KEYED)
def test_a_device_settings_list_is_keyed_as_declared(
    suffix: str, key: tuple[str, ...], places: int
) -> None:
    paths = _ending(suffix)
    assert len(paths) >= places
    for path in paths:
        assert _keys(ALL[path]) == {key}, path


@pytest.mark.parametrize(
    "suffix",
    [
        "inboundRouteLearning.filters",
        "outboundRouteAdvertisement.filters",
        "ospf.exclusionRoutes",
        "filters[].rules",
        "rules[].action.values",
        "nat.rules",
        "nat.dualRules",
        "nsd[].nextHop",
        "nsdV6[].nextHop",
    ],
)
def test_a_device_settings_list_whose_order_matters_is_declared_positional(
    suffix: str,
) -> None:
    for path in _ending(suffix):
        assert ALL[path] == {Positional()}, path


@pytest.mark.parametrize("suffix", ["GREPROP.links", "snmpv2c.communityList"])
def test_a_device_settings_list_whose_order_does_not_matter_is_by_value(
    suffix: str,
) -> None:
    for path in _ending(suffix):
        assert ALL[path] == {ByValue()}, path


def test_isolation_groups_hold_no_item() -> None:
    segment = DS.field("segments").node
    assert isinstance(segment, List)
    assert isinstance(segment.item, Object)
    vpn = segment.item.field("vpn").node
    assert isinstance(vpn, Object)
    detail = vpn.field("edge_to_edge_detail").node
    assert isinstance(detail, Object)
    held = detail.field("isolation_groups").annotation(MostItems)
    assert held is not None
    assert held.count == 0


def _option(value: str) -> dict[str, Json]:
    return {"option": 6, "type": "ip", "value": value}


def _with_options(*options: Json) -> Raw:
    stored = _ds(_seg(0))
    dhcp = {"enabled": True, "options": list(options)}
    stored["routedInterfaces"] = [{"name": "GE3", "segmentId": -1, "dhcpServer": dhcp}]
    return stored


_OPTIONS_AT: Final = "routedInterfaces[GE3].dhcpServer.options[#1]"


def test_stored_dhcp_options_repeating_an_option_code_read_and_are_a_repair() -> None:
    stored = _with_options(_option("1.1.1.1"), _option("2.2.2.2"))
    assert (_OPTIONS_AT, "not_unique", "warning") in _judged(stored, stored, "edge")
    assert "not_unique" in _repair_rules(stored, "edge")
    scope = Scope("edge", "deviceSettings")
    doc: Json = {"routedInterfaces": {"GE3": {"dhcpServer": {"enabled": False}}}}
    reading = read_document(DS, doc, stored, ctx=Context(scope))
    assert len(plan_edits(DS, stored, reading, scope)) == 1


@pytest.mark.parametrize(
    "options",
    [
        {"+": {"_op": "add", **_option("2.2.2.2")}},
        [_option("1.1.1.1"), _option("2.2.2.2")],
    ],
)
def test_a_document_repeating_a_dhcp_option_code_is_refused(options: Json) -> None:
    stored = _with_options(_option("1.1.1.1"))
    doc: Json = {"routedInterfaces": {"GE3": {"dhcpServer": {"options": options}}}}
    with pytest.raises(DocumentError):
        _ = read_document(DS, doc, stored, ctx=Context(Scope("edge", "deviceSettings")))


def _filters_doc(filters: Json) -> Json:
    learning: Json = {"inboundRouteLearning": {"filters": filters}}
    return {"routedInterfaces": {"GE3": {"ospf": learning}}}


def _with_filters(*filters: Json, layer: Layer = "profile") -> Raw:
    stored = _ds(_seg(0, layer), layer=layer)
    ospf: Json = {
        "enabled": True,
        "area": [0],
        "inboundRouteLearning": {"defaultAction": "LEARN", "filters": list(filters)},
    }
    row: dict[str, Json] = {"name": "GE3", "segmentId": -1, "ospf": ospf}
    if layer == "edge":
        row["override"] = True
    stored["routedInterfaces"] = [row]
    return stored


_ADVERTISE: Final[Json] = {"cidrIp": "10.0.0.0", "cidrPrefix": "24", "action": "LEARN"}
_BARE: Final[Json] = {"cidrIp": "10.0.1.0", "cidrPrefix": "24"}
_PROFILE: Final = Scope("profile", "deviceSettings")


def test_a_positional_list_item_leaving_out_a_required_field_is_refused() -> None:
    stored = _with_filters(_ADVERTISE, {**_BARE, "action": "IGNORE"})
    with pytest.raises(DocumentError) as raised:
        _ = read_document(
            DS, _filters_doc([_ADVERTISE, _BARE]), stored, ctx=Context(_PROFILE)
        )
    assert raised.value.rule == "item_incomplete"
    assert raised.value.data == {"field": "action"}
    assert raised.value.path.steps[-1] == AtStep(1)


def test_a_positional_list_item_stating_every_required_field_reads() -> None:
    stored = _with_filters(_ADVERTISE)
    whole: Json = [_ADVERTISE, {**_BARE, "action": "IGNORE"}]
    reading = read_document(DS, _filters_doc(whole), stored, ctx=Context(_PROFILE))
    assert len(plan_edits(DS, stored, reading, _PROFILE)) == 1


def test_an_edit_of_one_positional_item_by_its_place_reads() -> None:
    stored = _with_filters(_ADVERTISE)
    doc = _filters_doc({"#0": {"cidrPrefix": "16"}})
    reading = read_document(DS, doc, stored, ctx=Context(_PROFILE))
    assert len(plan_edits(DS, stored, reading, _PROFILE)) == 1


_LAYERS: Final = (_PROFILE, Scope("edge", "deviceSettings"))


def _layer_filters(scope: Scope, *filters: Json) -> Raw:
    assert scope.layer is not None
    return _with_filters(*filters, layer=scope.layer)


_IGNORE: Final[Json] = {"cidrIp": "10.0.2.0", "cidrPrefix": "24", "action": "IGNORE"}


def _warned(stored: Raw, doc: Json, scope: Scope) -> set[str]:
    assert scope.layer is not None
    units = {"deviceSettings": Unit("deviceSettings", 10, 5, stored, {})}
    found = plan_configuration(
        scope.layer, 100, units, {"deviceSettings": doc}, Facts(), Context(scope)
    )
    assert refusals(found.findings) == ()
    return {f.rule for f in found.findings if f.severity == "warning"}


def _edits(stored: Raw, doc: Json, scope: Scope) -> tuple[Edit, ...]:
    reading = read_document(DS, doc, stored, ctx=Context(scope))
    return tuple(plan_edits(DS, stored, reading, scope))


@pytest.mark.parametrize("scope", _LAYERS, ids=lambda s: str(s.layer))
def test_repeating_a_stored_item_that_lacks_a_required_field_is_a_warning(
    scope: Scope,
) -> None:
    stored = _layer_filters(scope, _ADVERTISE, _BARE)
    doc = _filters_doc([_ADVERTISE, _BARE])
    assert _edits(stored, doc, scope) == ()
    assert "item_incomplete" in _warned(stored, doc, scope)


@pytest.mark.parametrize("scope", _LAYERS, ids=lambda s: str(s.layer))
def test_appending_beside_a_stored_incomplete_item_adds_one_item(
    scope: Scope,
) -> None:
    stored = _layer_filters(scope, _ADVERTISE, _BARE)
    doc = _filters_doc([_ADVERTISE, _BARE, _IGNORE])
    (added,) = [e for e in _edits(stored, doc, scope) if isinstance(e, Add)]
    assert added.item == _IGNORE
    assert "item_incomplete" in _warned(stored, doc, scope)


@pytest.mark.parametrize("scope", _LAYERS, ids=lambda s: str(s.layer))
def test_a_named_export_of_a_stored_incomplete_item_reads_back_unchanged(
    scope: Scope,
) -> None:
    stored = _layer_filters(scope, _ADVERTISE, _BARE)
    exported = named(DS, stored, scope, profile=profile_for(scope))
    assert _edits(stored, exported, scope) == ()


@pytest.mark.parametrize("scope", _LAYERS, ids=lambda s: str(s.layer))
def test_a_stored_incomplete_item_is_a_repair(scope: Scope) -> None:
    assert scope.layer is not None
    stored = _with_filters(_ADVERTISE, _BARE)
    assert "item_incomplete" in _repair_rules(stored, scope.layer)
    assert "item_incomplete" not in _repair_rules(
        _with_filters(_ADVERTISE), scope.layer
    )


def test_a_new_item_leaving_out_a_required_field_is_refused() -> None:
    stored = _with_filters(_ADVERTISE)
    with pytest.raises(DocumentError) as raised:
        _ = read_document(
            DS, _filters_doc([_ADVERTISE, _BARE]), stored, ctx=Context(_PROFILE)
        )
    assert raised.value.rule == "item_incomplete"
    assert raised.value.path.steps[-1] == AtStep(1)
