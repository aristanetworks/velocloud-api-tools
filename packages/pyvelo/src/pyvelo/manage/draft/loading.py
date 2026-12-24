"""Reading the objects a draft edits, and those they refer to, from one enterprise."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Self

from pyvelo.client.enums.edge import GetEnterpriseEdgeListWith
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import GetApplicationsResult
from pyvelo.client.schemas.enterprise import GetEnterpriseEdgeList
from pyvelo.core.identity import EnterpriseIdentity
from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.bindings.helpers import as_object
from pyvelo.manage.draft.fields import DraftError
from pyvelo.manage.model import KIND_NOUNS, ResourceKey, kind_noun
from pyvelo.manage.model.common import names_of
from pyvelo.manage.observe import (
    Listing,
    catalogue_of,
    checked_read,
    list_objects,
    read_edge,
    read_own_enterprise,
    read_profile,
)
from pyvelo.manage.ownership import Kind, is_object_group
from pyvelo.manage.read import Observation, read_resource
from pyvelo.manage.snapshot import EdgeWire, ProfileWire, Snapshot, vco_id, vco_name
from pyvelo.manage.state import StateError
from pyvelo.manage.state_files import read_state

_MOST_NAMED: Final = 30


def label_of(key: ResourceKey) -> str:
    """*key* as a draft's errors and plans name it: profile Branch."""
    return f"{kind_noun(key.kind)} {key.name}"


@dataclass
class Enterprise:
    """The enterprise a token belongs to: its lists, and the objects read so far."""

    client: VcoClientProtocol
    identity: EnterpriseIdentity
    listing: Listing
    catalogue: GetApplicationsResult
    ids: dict[ResourceKey, int] = field(default_factory=dict[ResourceKey, int])
    """The VCO ID of each object read."""
    _profiles: dict[str, ProfileWire] = field(default_factory=dict[str, ProfileWire])
    _edges: dict[str, EdgeWire] = field(default_factory=dict[str, EdgeWire])

    @classmethod
    async def opened(cls, client: VcoClientProtocol) -> Self:
        """List what the token's enterprise holds; no configuration is read yet."""
        found = await read_own_enterprise(client)
        listing = await list_objects(client, found.enterprise_id)
        catalogue = await catalogue_of(client, found.enterprise_id)
        return cls(client, found, listing, catalogue)

    def _rows(self, kind: Kind) -> Sequence[Mapping[str, Json]]:
        if is_object_group(kind):
            return self.listing.groups[kind]
        return self.listing.profiles if kind == "Profile" else self.listing.edges

    def lists(self, key: ResourceKey) -> bool:
        """Whether the enterprise has an object of *key*'s kind and name."""
        return any(vco_name(row) == key.name for row in self._rows(key.kind))

    def missing(self, key: ResourceKey) -> str:
        """That there is no *key*, and which names there are."""
        names = sorted(vco_name(row) for row in self._rows(key.kind))
        more = len(names) - _MOST_NAMED
        shown = names_of(names[:_MOST_NAMED]) + (f" and {more} more" * (more > 0))
        return f"no {kind_noun(key.kind)} is named {key.name!r}; there is: {shown}"

    def snapshot(self) -> Snapshot:
        """What the lists show, and the objects read so far."""
        return self.listing.snapshot(
            self.catalogue, self._profiles, self._edges, self.listing.groups
        )

    def keep(self, read: Snapshot) -> None:
        """Take the profiles and edges of *read*, a later reading, as they are now."""
        self._profiles.update(read.profiles)
        self._edges.update(read.edges)

    async def read(self, key: ResourceKey) -> Observation:
        """*key*'s object, read once; refused when no one object has its name."""
        if key not in self.ids:
            rows = [row for row in self._rows(key.kind) if vco_name(row) == key.name]
            if not rows:
                raise DraftError(self.missing(key))
            if len(rows) > 1:
                many = KIND_NOUNS[key.kind][1]
                raise DraftError(
                    f"{len(rows)} {many} are named {key.name!r}; rename one first"
                )
            await self._read_modules(key, rows[0])
            self.ids[key] = vco_id(rows[0])
        snapshot = self.snapshot()
        found = read_resource(snapshot, key, Names.of(snapshot))
        if found is None:
            raise DraftError(self.missing(key))
        return found

    async def edges_on(self, profile: ResourceKey) -> list[EdgeWire]:
        """Each edge on *profile* as the VCO has it now, its own settings included."""
        own, number = self.listing.enterprise_id, self.ids[profile]
        rows = await checked_read(
            "the edge list",
            self.client.enterprise.get_enterprise_edge_list_rows(
                GetEnterpriseEdgeList(
                    enterprise_id=own, with_=[GetEnterpriseEdgeListWith.CONFIGURATION]
                )
            ),
        )
        return [
            await read_edge(self.client, row, own, self._profiles)
            for row in rows
            if _profile_id(row) == number
        ]

    async def _read_modules(self, key: ResourceKey, row: Mapping[str, Json]) -> None:
        own = self.listing.enterprise_id
        if key.kind == "Profile":
            self._profiles[key.name] = await read_profile(self.client, row, own)
        elif key.kind == "Edge":
            self._edges[key.name] = await read_edge(
                self.client, row, own, self._profiles
            )


def _profile_id(row: Mapping[str, Json]) -> Json:
    """The ID of the profile that the edge of *row*, from the edge list, is on."""
    return as_object(as_object(row.get("configuration")).get("enterprise")).get("id")


def recorded_ids(state: Path) -> frozenset[tuple[Kind, int]]:
    """Each object the configuration files under *state*, a state folder, manage."""
    if not state.is_dir():
        raise DraftError(f"there is no state folder at {state}")
    targets = sorted(folder.name for folder in state.iterdir() if folder.is_dir())
    try:
        found = [read_state(state, target) for target in targets]
    except StateError as error:
        raise DraftError(str(error)) from error
    if not any(target.id_lines() for target in found):
        raise DraftError(
            f"{state} holds no state; give the folder that `apply` is given as --state"
        )
    return frozenset(
        (key.kind, number) for target in found for key, number in target.ids.items()
    )
