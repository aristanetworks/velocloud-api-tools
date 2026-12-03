from typing import Final

import pytest
from pyvelo.client.models.configuration.device_settings.root import DeviceSettingsData
from pyvelo.engine.annotations import MostItems
from pyvelo.engine.document import Context, DocumentError, plan_edits, read_document
from pyvelo.engine.json import Json
from pyvelo.engine.places import Scope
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
