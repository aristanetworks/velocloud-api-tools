"""Reads of an edge's BGP in each segment: neighbors and route filters."""

import re
from collections.abc import Mapping
from ipaddress import IPv4Address, IPv4Network
from typing import Final, Literal, TypedDict

from pyvelo.config.bindings.base import (
    Names,
    Read,
    SegmentBinding,
    Unrepresentable,
)
from pyvelo.config.bindings.helpers import (
    as_object,
    built,
    expect,
    listed,
    per_segment,
    read_each,
    read_keyed,
    segments_where,
    typed,
    unknown_key,
)
from pyvelo.config.flatten import render_value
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
    neighborIp: str | int
    neighborAS: str
    inboundFilter: dict[str, Json]
    outboundFilter: dict[str, Json]


type _FilterId = str | int | None


class _Filter(TypedDict):
    id: _FilterId
    name: str
    rules: Json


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
            f"{label}: action.type is {render_value(action.get('type'))}"
        )
    values = action.get("values")
    if values != (NO_VALUE if kind == "permit" else []):
        return Unrepresentable(f"{label}: action.values is {render_value(values)}")
    try:
        prefix = IPv4Network(str(match.get("value")))
    except ValueError:
        return Unrepresentable(f"{label}: {match.get('value')} is not an IPv4 prefix")
    exact = match.get("exactMatch") is True
    return built(label, lambda: FilterRule(prefix=prefix, exact=exact, action=kind))


def read_filter(raw: Json) -> Read[tuple[_FilterId, str, tuple[FilterRule, ...]]]:
    """Route filter row *raw* as its id, name and rules."""
    if not is_dict(raw):
        return Unrepresentable("a filter is not an object")
    row = typed("filter", raw, _Filter)
    if isinstance(row, Unrepresentable):
        return row
    label = f"filter {row['name']!r}"
    items = listed(label, "rules", row["rules"])
    if isinstance(items, Unrepresentable):
        return items
    rules = read_each(
        enumerate(items, 1),
        lambda numbered: _rule(f"{label} rule {numbered[0]}", numbered[1]),
    )
    if isinstance(rules, Unrepresentable):
        return rules
    return row["id"], row["name"], rules


def _twice(name: str) -> str:
    return f"filter {name!r}: listed twice"


def _filters(
    raw: Json,
) -> Read[tuple[dict[_FilterId, str], dict[str, tuple[FilterRule, ...]]]]:
    items = listed("BGP", "filters", raw)
    if isinstance(items, Unrepresentable):
        return items
    ids: set[_FilterId] = set()

    def read(item: Json) -> Read[tuple[str, tuple[_FilterId, tuple[FilterRule, ...]]]]:
        found = read_filter(item)
        if isinstance(found, Unrepresentable):
            return found
        identity, name, rules = found
        if identity in ids:
            return Unrepresentable(_twice(name))
        ids.add(identity)
        return name, (identity, rules)

    found = read_keyed(items, read, _twice)
    if isinstance(found, Unrepresentable):
        return found
    return (
        {identity: name for name, (identity, _) in found.items()},
        {name: rules for name, (_, rules) in found.items()},
    )


def _filter_names(
    label: str, side: str, block: dict[str, Json], names: dict[_FilterId, str]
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


def _neighbor(
    raw: Json, names: dict[_FilterId, str]
) -> Read[tuple[IPv4Address, Neighbor]]:
    if not is_dict(raw):
        return Unrepresentable("a neighbor is not an object")
    label = f"neighbor {raw.get('neighborIp')}"
    row = typed(label, raw, _Neighbor)
    if isinstance(row, Unrepresentable):
        return row
    endpoint = expect(label, raw, TYPICAL_NEIGHBOR) or _endpoint(label, row)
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


def _neighbors(
    raw: Json, names: dict[_FilterId, str]
) -> Read[dict[IPv4Address, Neighbor]]:
    items = listed("BGP", "neighbors", raw)
    if isinstance(items, Unrepresentable):
        return items
    return read_keyed(
        items,
        lambda item: _neighbor(item, names),
        lambda address: f"neighbor {address}: listed twice",
    )


def _local_as(block: dict[str, Json]) -> Read[int]:
    asn, lower = block.get("ASN"), block.get("asn")
    if asn is not None and lower is not None and str(lower) != str(asn):
        return Unrepresentable(
            f"ASN is {render_value(asn)} but asn is {render_value(lower)}"
        )
    key, value = ("asn", lower) if asn is None and lower is not None else ("ASN", asn)
    if isinstance(value, bool) or not DIGITS.fullmatch(str(value)):
        return Unrepresentable(f"{key} is {render_value(value)}, not a number")
    return int(str(value))


def _sub_block_problem(
    block: dict[str, Json], key: str, typical: Mapping[str, Json]
) -> Unrepresentable | None:
    found = block.get(key, {})
    if not is_dict(found):
        return Unrepresentable(f"BGP: {key} is {render_value(found)}, not an object")
    return expect(f"BGP {key}", found, {}, typical)


def _bgp(block: dict[str, Json]) -> Read[Bgp]:
    local_as = _local_as(block)
    if isinstance(local_as, Unrepresentable):
        return local_as
    if problem := (
        expect("BGP", block, {}, TYPICAL)
        or _sub_block_problem(block, "defaultRoute", TYPICAL_DEFAULT_ROUTE)
        or _sub_block_problem(block, "ospf", TYPICAL_OSPF)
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


def _bgps(wire: EdgeWire, names: Names) -> Read[dict[str, Read[Bgp | None]]]:
    """The edge's own BGP of each segment; BGP the edge does not own is held."""
    del names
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
                f" {render_value(block.get('override'))};"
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


BGP: Final = SegmentBinding[EdgeWire, Bgp | None]("bgp", _bgps, "deviceSettings")
