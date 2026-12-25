"""The business policy rules that an edge has of its own, besides its profile's."""

from collections.abc import Iterator, Mapping

from pyvelo.client.enums.edge import GetEnterpriseEdgeListWith
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.enterprise import GetEnterpriseEdgeList
from pyvelo.core.json import Json, is_dict
from pyvelo.manage.bindings.base import Read, Unrepresentable
from pyvelo.manage.bindings.calls.ids import enterprise_of
from pyvelo.manage.bindings.helpers import as_list, as_object, per_segment
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.observe import ObserveError, checked_read, read_edge
from pyvelo.manage.snapshot import EdgeWire, Snapshot, vco_id, vco_name


def known_policy[T](edge: EdgeWire, found: Read[T]) -> T:
    """*found*, read from *edge*'s business policy; ObserveError if it was not."""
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
    for name, rules in known_policy(edge, found).items():
        yield from ((name, rule) for rule in known_policy(edge, rules) if is_dict(rule))


def _profile_id(row: Mapping[str, Json]) -> Json:
    """The ID of the profile that the edge of *row*, from the edge list, is on."""
    configuration = as_object(row.get("configuration"))
    return as_object(configuration.get("enterprise")).get("id")


def is_on(edge: EdgeWire, snapshot: Snapshot, profile: ResourceKey) -> bool:
    """Whether *edge* is on *profile*."""
    number = vco_id(snapshot.profiles[profile.name].record)
    return edge.profile is not None and vco_id(edge.profile.record) == number


async def edges_on(
    client: VcoClientProtocol, snapshot: Snapshot, profile: ResourceKey
) -> tuple[EdgeWire, ...]:
    """Each edge on *profile* with its own settings; reads those *snapshot* lacks."""
    number = vco_id(snapshot.profiles[profile.name].record)
    read = {str(edge.record["logicalId"]): edge for edge in snapshot.edges.values()}
    if snapshot.edge_names.keys() <= read.keys():
        return tuple(e for e in read.values() if is_on(e, snapshot, profile))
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
