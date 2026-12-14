"""Reads of an edge's BGP in each segment: neighbors and route filters."""

import json
import re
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
    as_object,
    built,
    expect,
    lacks,
    listed,
    per_segment,
    segments_where,
    typed,
    unknown_key,
)
from pyvelo.config.model.edge import Bgp, FilterRule, Neighbor
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import Json, is_dict

DIGITS: Final = re.compile(r"[0-9]+")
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
RULE_KEYS: Final = frozenset({"match", "action"})
MATCH_KEYS: Final = frozenset({"type", "value", "exactMatch"})
ACTION_KEYS: Final = frozenset({"communityAdditive", "type", "values"})
NO_VALUE: Final[list[Json]] = [{"type": "NONE", "value": ""}]
INHERITED: Final = "BGP comes from the profile; profile BGP is not supported yet"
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
    if not is_dict(raw) or not is_dict(match) or not is_dict(action):
        return Unrepresentable(f"{label}: lacks match or action")
    if problem := (
        unknown_key(label, raw, RULE_KEYS)
        or unknown_key(f"{label} match", match, MATCH_KEYS)
        or unknown_key(f"{label} action", action, ACTION_KEYS)
        or expect(f"{label}: match", match, TYPICAL_MATCH)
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
    items = listed(label, "rules", row["rules"])
    if isinstance(items, Unrepresentable):
        return items
    rules: list[FilterRule] = []
    for number, item in enumerate(items, 1):
        rule = _rule(f"{label} rule {number}", item)
        if isinstance(rule, Unrepresentable):
            return rule
        rules.append(rule)
    return row["id"], row["name"], tuple(rules)


def _filters(
    raw: Json,
) -> Read[tuple[dict[str, str], dict[str, tuple[FilterRule, ...]]]]:
    items = listed("BGP", "filters", raw)
    if isinstance(items, Unrepresentable):
        return items
    names: dict[str, str] = {}
    found: dict[str, tuple[FilterRule, ...]] = {}
    for item in items:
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
    ids = listed(f"{label} {side}", "ids", block.get("ids"))
    if isinstance(ids, Unrepresentable):
        return ids
    chosen: list[str] = []
    for identity in ids:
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


def _neighbors(raw: Json, names: dict[str, str]) -> Read[dict[IPv4Address, Neighbor]]:
    items = listed("BGP", "neighbors", raw)
    if isinstance(items, Unrepresentable):
        return items
    found: dict[IPv4Address, Neighbor] = {}
    for item in items:
        read = _neighbor(item, names)
        if isinstance(read, Unrepresentable):
            return read
        address, neighbor = read
        if address in found:
            return Unrepresentable(f"neighbor {address}: listed twice")
        found[address] = neighbor
    return found


def _local_as(block: dict[str, Json]) -> Read[int]:
    asn, lower = block.get("ASN"), block.get("asn")
    if asn is not None and lower is not None and str(lower) != str(asn):
        return Unrepresentable(
            f"ASN is {json.dumps(asn)} but asn is {json.dumps(lower)}"
        )
    key, value = ("asn", lower) if asn is None and lower is not None else ("ASN", asn)
    if isinstance(value, bool) or not DIGITS.fullmatch(str(value)):
        return Unrepresentable(f"{key} is {json.dumps(value)}, not a number")
    return int(str(value))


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
    neighbors = _neighbors(block.get("neighbors"), names)
    if isinstance(neighbors, Unrepresentable):
        return neighbors
    return built(
        "BGP", lambda: Bgp(local_as=local_as, neighbors=neighbors, filters=rules)
    )


def _bgp_on(entry: dict[str, Json]) -> bool:
    return as_object(entry.get("bgp")).get("enabled") is True


@dataclass
class EdgeBgp(EdgeSegmentBinding[Bgp | None]):
    """Reads the edge's own BGP per segment; BGP the edge does not own is held."""

    field: str = "bgp"

    @override
    def get(self, wire: EdgeWire, names: Names) -> Read[dict[str, Read[Bgp | None]]]:
        """The edge's own BGP of each segment that has some, or why not."""
        inherited = (
            segments_where(wire.profile, "deviceSettings", _bgp_on)
            if wire.profile
            else frozenset[str]()
        )
        if isinstance(inherited, Unrepresentable):
            return per_segment(wire, "deviceSettings", lambda _, __: inherited)
        owned: set[str] = set()

        def segment(name: str, entry: dict[str, Json]) -> Read[Bgp | None] | None:
            block = as_object(entry.get("bgp"))
            if block.get("override") is True:
                owned.add(name)
                return _bgp(block) if block.get("enabled") is True else None
            if block.get("enabled") is True:
                return Unrepresentable(
                    "BGP: enabled is true but override is"
                    f" {json.dumps(block.get('override'))};"
                    " the edge does not own this BGP"
                )
            return None

        found: Read[dict[str, Read[Bgp | None]]] = per_segment(
            wire, "deviceSettings", segment
        )
        if isinstance(found, Unrepresentable):
            return found
        for name in inherited - owned:
            _ = found.setdefault(name, Unrepresentable(INHERITED))
        return found


BGP: Final = EdgeBgp()
