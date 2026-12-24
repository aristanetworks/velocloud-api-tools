"""Which business policy rules, as stored, backhaul through which hubs."""

from collections.abc import Iterator, Mapping
from typing import NamedTuple

from pyvelo.core.json import Json, is_dict
from pyvelo.manage.bindings.base import Read, Unrepresentable
from pyvelo.manage.bindings.helpers import as_list, as_object, per_segment
from pyvelo.manage.identity import ConfiguredWire


class HubUse(NamedTuple):
    """A rule, by segment and name, and a hub edge it backhauls through."""

    segment: str
    rule: str
    hub: str


def _hub_ids(rule: Mapping[str, Json]) -> Iterator[str]:
    route = as_object(as_object(rule.get("action")).get("edge2CloudRouteAction"))
    for entry in as_list(as_object(route.get("routeCfg")).get("backhaulEdges")):
        if isinstance(number := as_object(entry).get("edgeLogicalId"), str):
            yield number


def hub_uses(
    wire: ConfiguredWire, edge_names: Mapping[str, str]
) -> Read[tuple[HubUse, ...]]:
    """Each use of a hub by *wire*'s rules and default rules, readable or not."""
    if "QOS" not in wire.modules:
        return ()
    segments = per_segment(wire, "QOS", lambda _, entry: entry)
    if isinstance(segments, Unrepresentable):
        return segments
    found: list[HubUse] = []
    for name, entry in segments.items():
        if isinstance(entry, Unrepresentable):
            return entry
        for rule in (*as_list(entry.get("rules")), *as_list(entry.get("defaults"))):
            if is_dict(rule):
                hubs = (edge_names.get(number) for number in _hub_ids(rule))
                found += (
                    HubUse(name, str(rule.get("name")), hub)
                    for hub in hubs
                    if hub is not None
                )
    return tuple(found)
