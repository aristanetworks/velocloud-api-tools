"""The business policy rules that an edge has of its own, besides its profile's.

The VCO leaves them naming a hub that the profile drops.
"""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import NamedTuple, override

from pyvelo.client.enums.edge import GetEnterpriseEdgeListWith
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.enterprise import GetEnterpriseEdgeList
from pyvelo.core.json import Json, is_dict
from pyvelo.manage.bindings.base import Read, Unrepresentable
from pyvelo.manage.bindings.calls.ids import enterprise_of
from pyvelo.manage.bindings.helpers import as_list, as_object, per_segment
from pyvelo.manage.bindings.hub_use import hub_uses
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.observe import ObserveError, checked_read, read_edge
from pyvelo.manage.snapshot import EdgeWire, Snapshot, vco_id, vco_name


class HubInUse(NamedTuple):
    """An edge's own rule that uses a hub its profile drops."""

    profile: ResourceKey
    segment: str
    hub: str
    edge: str
    rule: str

    @override
    def __str__(self) -> str:
        """Why the hub stays, and what to change first."""
        return (
            f"VPN hub {self.hub} is still used by edge {self.edge}'s own business"
            f' policy rule "{self.rule}"; change that rule first'
        )


@dataclass(frozen=True)
class RulesInTheWay:
    """The edges read on each profile that drops a hub, and the rules in the way."""

    edges: Mapping[ResourceKey, tuple[EdgeWire, ...]]
    in_use: tuple[HubInUse, ...]


def _known[T](edge: EdgeWire, found: Read[T]) -> T:
    if isinstance(found, Unrepresentable):
        raise ObserveError(
            f"the business policy of edge {vco_name(edge.record)} cannot be read:"
            f" {found.reason}"
        )
    return found


def own_rules(edge: EdgeWire) -> Iterator[tuple[str, dict[str, Json]]]:
    """Each rule *edge* has of its own, with its segment's name."""
    if "QOS" not in edge.modules:
        return
    found = per_segment(edge, "QOS", lambda _, entry: as_list(entry.get("rules")))
    for name, rules in _known(edge, found).items():
        yield from ((name, rule) for rule in _known(edge, rules) if is_dict(rule))


def _profile_id(row: Mapping[str, Json]) -> Json:
    """The ID of the profile that the edge of *row*, from the edge list, is on."""
    configuration = as_object(row.get("configuration"))
    return as_object(configuration.get("enterprise")).get("id")


async def edges_on(
    client: VcoClientProtocol, snapshot: Snapshot, profile: ResourceKey
) -> tuple[EdgeWire, ...]:
    """Each edge on *profile* with its own settings; reads those *snapshot* lacks."""
    number = vco_id(snapshot.profiles[profile.name].record)
    read = {str(edge.record["logicalId"]): edge for edge in snapshot.edges.values()}
    if snapshot.edge_names.keys() <= read.keys():
        return tuple(
            edge
            for edge in read.values()
            if edge.profile is not None and vco_id(edge.profile.record) == number
        )
    enterprise_id = enterprise_of(snapshot)
    rows = await checked_read(
        "the edge list",
        client.enterprise.get_enterprise_edge_list_rows(
            GetEnterpriseEdgeList(
                enterprise_id=enterprise_id,
                with_=[GetEnterpriseEdgeListWith.CONFIGURATION],
            )
        ),
    )
    return tuple(
        [
            read.get(str(row.get("logicalId")))
            or await read_edge(client, row, enterprise_id, snapshot.profiles)
            for row in rows
            if _profile_id(row) == number
        ]
    )


async def rules_in_the_way(
    client: VcoClientProtocol,
    snapshot: Snapshot,
    dropped: Mapping[ResourceKey, frozenset[tuple[str, str]]],
) -> RulesInTheWay:
    """The edges of each profile in *dropped*, and their own rules on its hubs.

    *dropped* holds each hub that a profile no longer lists, after its segment.
    """
    edges = {key: await edges_on(client, snapshot, key) for key in dropped}
    in_use = tuple(
        HubInUse(key, use.segment, use.hub, vco_name(edge.record), use.rule)
        for key, hubs in dropped.items()
        for edge in edges[key]
        for use in _known(edge, hub_uses(edge, snapshot.edge_names))
        if (use.segment, use.hub) in hubs
    )
    return RulesInTheWay(edges, in_use)
