"""Reading the edges that the checks before a run need besides those of its files."""

from collections.abc import Mapping, Sequence
from typing import final

from pyvelo.client.enums.edge import GetEnterpriseEdgeListWith
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.core.json import Json
from pyvelo.manage.bindings.calls.ids import enterprise_of
from pyvelo.manage.bindings.helpers import as_object
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.observe import list_edges, read_edge
from pyvelo.manage.snapshot import EdgeWire, Snapshot, vco_id


def _profile_id(row: Mapping[str, Json]) -> Json:
    """The ID of the profile that the edge of *row*, from the edge list, is on."""
    configuration = as_object(row.get("configuration"))
    return as_object(configuration.get("enterprise")).get("id")


def is_on(edge: EdgeWire, snapshot: Snapshot, profile: ResourceKey) -> bool:
    """Whether *edge* is on *profile*."""
    number = vco_id(snapshot.profiles[profile.name].record)
    return edge.profile is not None and vco_id(edge.profile.record) == number


@final
class EdgeReader:
    """A plan's reads of edges, each edge's configuration read at most once."""

    def __init__(self, client: VcoClientProtocol, snapshot: Snapshot) -> None:
        """Start with the edges of *snapshot*; read the others from *client*."""
        self._client = client
        self._snapshot = snapshot
        self._read = {vco_id(edge.record): edge for edge in snapshot.edges.values()}
        self._listed: Sequence[Mapping[str, Json]] | None = None

    async def records_on(self, profile: ResourceKey) -> tuple[Mapping[str, Json], ...]:
        """The record of each edge on *profile*, for `wire`.

        Lists the edges only if the snapshot lacks some.
        """
        snapshot = self._snapshot
        held = {str(edge.record["logicalId"]) for edge in snapshot.edges.values()}
        if snapshot.edge_names.keys() <= held:
            return tuple(
                edge.record
                for edge in snapshot.edges.values()
                if is_on(edge, snapshot, profile)
            )
        number = vco_id(snapshot.profiles[profile.name].record)
        return tuple(r for r in await self._rows() if _profile_id(r) == number)

    async def on_profile(self, profile: ResourceKey) -> tuple[EdgeWire, ...]:
        """Each edge on *profile*."""
        return tuple([await self.wire(r) for r in await self.records_on(profile)])

    async def wire(self, record: Mapping[str, Json]) -> EdgeWire:
        """The edge with the VCO ID of *record*, read by it if it was not read yet.

        The first record is kept: without `modelNumber`, the edge has no known family.
        """
        number = vco_id(record)
        if (found := self._read.get(number)) is None:
            found = await read_edge(
                self._client,
                record,
                enterprise_of(self._snapshot),
                self._snapshot.profiles,
            )
            self._read[number] = found
        return found

    async def _rows(self) -> Sequence[Mapping[str, Json]]:
        if self._listed is None:
            self._listed = await list_edges(
                self._client,
                enterprise_of(self._snapshot),
                [GetEnterpriseEdgeListWith.CONFIGURATION],
            )
        return self._listed
