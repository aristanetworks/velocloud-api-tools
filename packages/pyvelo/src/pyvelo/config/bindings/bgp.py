"""Reads of an edge's BGP in each segment: neighbors and route filters."""

import json
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from typing import Final, Literal, TypedDict, override

from pyvelo.config.bindings.base import (
    EdgeSegmentBinding,
    Names,
    Read,
    Unrepresentable,
)
from pyvelo.config.bindings.helpers import (
    built,
    expect,
    lacks,
    module_data,
    segment_name,
    typed,
)
from pyvelo.config.model.edge import Bgp, FilterRule, Neighbor
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import Json, is_dict, is_list

TYPICAL: Final[dict[str, Json]] = {
    "holdtime": "180",
    "keepalive": "60",
    "connectedRoutes": True,
    "aggregation": [],
    "networks": [],
    "enableGracefulRestart": False,
}
TYPICAL_DEFAULT_ROUTE: Final[dict[str, Json]] = {
    "enabled": False,
    "defaultRouteFilterIds": ["sameAsOutbound"],
}
TYPICAL_OSPF: Final[dict[str, Json]] = {"enabled": False}
TYPICAL_NEIGHBOR: Final[dict[str, Json]] = {
    "maxHop": "1",
    "defaultRouteFilterIds": ["sameAsOutbound"],
}
TYPICAL_MATCH: Final[dict[str, Json]] = {"type": "PREFIX"}
TYPICAL_ACTION: Final[dict[str, Json]] = {"communityAdditive": False}
NO_VALUE: Final[list[Json]] = [{"type": "NONE", "value": ""}]
ACTIONS: Final[dict[str, Literal["permit", "deny"]]] = {
    "PERMIT": "permit",
    "DENY": "deny",
}


class _Neighbor(TypedDict):
    neighborIp: str
    neighborAS: str
    inboundFilter: dict[str, Json]
    outboundFilter: dict[str, Json]


class _Filter(TypedDict):
    id: str
    name: str
    rules: list[Json]


def _rule(label: str, raw: Json) -> Read[FilterRule]:
    match = raw.get("match") if is_dict(raw) else None
    action = raw.get("action") if is_dict(raw) else None
    if not is_dict(match) or not is_dict(action):
        return Unrepresentable(f"{label}: lacks match or action")
    if problem := (
        expect(f"{label}: match", match, TYPICAL_MATCH)
        or expect(f"{label}: action", action, TYPICAL_ACTION)
    ):
        return problem
    kind = ACTIONS.get(str(action.get("type")))
    if kind is None:
        return Unrepresentable(
            f"{label}: action.type is {json.dumps(action.get('type'))}"
        )
    values = action.get("values")
    if values != (NO_VALUE if kind == "permit" else []):
        return Unrepresentable(f"{label}: action.values is {json.dumps(values)}")
    try:
        prefix = IPv4Network(str(match.get("value")))
    except ValueError:
        return Unrepresentable(f"{label}: {match.get('value')} is not an IPv4 prefix")
    exact = match.get("exactMatch") is True
    return built(label, lambda: FilterRule(prefix=prefix, exact=exact, action=kind))


def _filter(raw: Json) -> Read[tuple[str, str, tuple[FilterRule, ...]]]:
    if not is_dict(raw):
        return Unrepresentable("a filter is not an object")
    if problem := lacks("filter", raw, _Filter.__required_keys__):
        return problem
    row = typed(raw, _Filter)
    label = f"filter {row['name']!r}"
    rules: list[FilterRule] = []
    for number, item in enumerate(row["rules"] if is_list(row["rules"]) else [], 1):
        rule = _rule(f"{label} rule {number}", item)
        if isinstance(rule, Unrepresentable):
            return rule
        rules.append(rule)
    return row["id"], row["name"], tuple(rules)


def _filters(
    raw: Json,
) -> Read[tuple[dict[str, str], dict[str, tuple[FilterRule, ...]]]]:
    names: dict[str, str] = {}
    found: dict[str, tuple[FilterRule, ...]] = {}
    for item in raw if is_list(raw) else []:
        read = _filter(item)
        if isinstance(read, Unrepresentable):
            return read
        identity, name, rules = read
        if name in found or identity in names:
            return Unrepresentable(f"filter {name!r}: listed twice")
        names[identity] = name
        found[name] = rules
    return names, found


def _filter_names(
    label: str, side: str, block: dict[str, Json], names: dict[str, str]
) -> Read[tuple[str, ...]]:
    ids = block.get("ids")
    chosen: list[str] = []
    for identity in ids if is_list(ids) else []:
        if not isinstance(identity, str) or identity not in names:
            return Unrepresentable(
                f"{label}: {side} names no filter with id {identity!r}"
            )
        chosen.append(names[identity])
    return tuple(chosen)


def _endpoint(label: str, row: _Neighbor) -> Read[tuple[IPv4Address, int]]:
    try:
        return IPv4Address(row["neighborIp"]), int(row["neighborAS"])
    except ValueError:
        return Unrepresentable(
            f"{label}: {row['neighborIp']} or AS {row['neighborAS']} is not valid"
        )


def _neighbor(raw: Json, names: dict[str, str]) -> Read[tuple[IPv4Address, Neighbor]]:
    if not is_dict(raw):
        return Unrepresentable("a neighbor is not an object")
    label = f"neighbor {raw.get('neighborIp')}"
    if problem := lacks(label, raw, _Neighbor.__required_keys__) or expect(
        label, raw, TYPICAL_NEIGHBOR
    ):
        return problem
    row = typed(raw, _Neighbor)
    endpoint = _endpoint(label, row)
    if isinstance(endpoint, Unrepresentable):
        return endpoint
    address, remote_as = endpoint
    inbound = _filter_names(label, "inboundFilter", row["inboundFilter"], names)
    if isinstance(inbound, Unrepresentable):
        return inbound
    outbound = _filter_names(label, "outboundFilter", row["outboundFilter"], names)
    if isinstance(outbound, Unrepresentable):
        return outbound
    neighbor = built(
        label,
        lambda: Neighbor(remote_as=remote_as, inbound=inbound, outbound=outbound),
    )
    return neighbor if isinstance(neighbor, Unrepresentable) else (address, neighbor)


def _local_as(block: dict[str, Json]) -> Read[int]:
    asn, lower = block.get("ASN"), block.get("asn")
    if lower is not None and str(lower) != str(asn):
        return Unrepresentable(
            f"ASN is {json.dumps(asn)} but asn is {json.dumps(lower)}"
        )
    try:
        return int(str(asn))
    except ValueError:
        return Unrepresentable(f"ASN is {json.dumps(asn)}, not a number")


def _bgp(block: dict[str, Json]) -> Read[Bgp]:
    local_as = _local_as(block)
    if isinstance(local_as, Unrepresentable):
        return local_as
    default_route, ospf = block.get("defaultRoute"), block.get("ospf")
    if problem := (
        expect("BGP", block, TYPICAL)
        or expect(
            "BGP defaultRoute",
            default_route if is_dict(default_route) else {},
            TYPICAL_DEFAULT_ROUTE,
        )
        or expect("BGP ospf", ospf if is_dict(ospf) else {}, TYPICAL_OSPF)
    ):
        return problem
    filters = _filters(block.get("filters"))
    if isinstance(filters, Unrepresentable):
        return filters
    names, rules = filters
    neighbors: dict[IPv4Address, Neighbor] = {}
    items = block.get("neighbors")
    for item in items if is_list(items) else []:
        read = _neighbor(item, names)
        if isinstance(read, Unrepresentable):
            return read
        address, neighbor = read
        if address in neighbors:
            return Unrepresentable(f"neighbor {address}: listed twice")
        neighbors[address] = neighbor
    return built(
        "BGP", lambda: Bgp(local_as=local_as, neighbors=neighbors, filters=rules)
    )


@dataclass
class EdgeBgp(EdgeSegmentBinding[Bgp | None]):
    """Reads the edge's own BGP per segment; any other BGP block is not read."""

    field: str = "bgp"

    @override
    def get(self, wire: EdgeWire, names: Names) -> dict[str, Read[Bgp | None]]:
        """The BGP of each segment that has the edge's own, or why not."""
        entries = module_data(wire, "deviceSettings").get("segments")
        found: dict[str, Read[Bgp | None]] = {}
        for entry in entries if is_list(entries) else []:
            if not is_dict(entry):
                continue
            block = entry.get("bgp")
            if (
                is_dict(block)
                and block.get("enabled") is True
                and block.get("override") is True
            ):
                found[segment_name(entry)] = _bgp(block)
        return found


BGP: Final = EdgeBgp()
