"""Reading the objects a draft edits, and those they refer to, from one enterprise."""

import uuid
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Final, NamedTuple, Self

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import GetApplicationsResult
from pyvelo.core.identity import EnterpriseIdentity
from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.draft.fields import DraftError, some_of
from pyvelo.manage.model import KIND_NOUNS, ResourceKey, kind_noun
from pyvelo.manage.observe import (
    Listing,
    catalogue_of,
    list_object_groups,
    list_objects,
    read_edge,
    read_own_enterprise,
    read_profile,
)
from pyvelo.manage.ownership import Kind, ObjectGroupKind, is_object_group
from pyvelo.manage.read import Observation, read_resource
from pyvelo.manage.snapshot import (
    EdgeWire,
    ProfileWire,
    Snapshot,
    by_name,
    vco_id,
    vco_name,
)
from pyvelo.manage.state import StateError
from pyvelo.manage.state_files import read_state

OPEN_NEW: Final = "open a new draft"
SINCE: Final = "in the VCO since the draft read it"
REOPEN: Final = f"{SINCE}; {OPEN_NEW}"


def label_of(key: ResourceKey) -> str:
    """*key* as a draft's errors and plans name it: profile Branch."""
    return f"{kind_noun(key.kind)} {key.name}"


def opener_of(kind: Kind) -> str:
    """The method of a draft that opens an object of *kind*."""
    return kind_noun(kind).replace(" ", "_")


def group_keys(
    names: Mapping[ObjectGroupKind, Iterable[str]],
) -> tuple[ResourceKey, ...]:
    """The key of each object group, from the *names* of each kind."""
    return tuple(ResourceKey(kind, name) for kind in names for name in names[kind])


def group_named(name: str, keys: Iterable[ResourceKey]) -> ResourceKey | None:
    """The object group of *keys*, of either kind, that has *name*, ignoring case."""
    folded = name.casefold()
    groups = (key for key in keys if is_object_group(key.kind))
    return next((key for key in groups if key.name.casefold() == folded), None)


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

    @property
    def groups(self) -> tuple[ResourceKey, ...]:
        """Every address group and service group."""
        groups = self.listing.groups.items()
        return group_keys({kind: map(vco_name, rows) for kind, rows in groups})

    def group_id(self, key: ResourceKey) -> str:
        """The logical ID of the object group *key*; DraftError if it is not listed."""
        for row in self._rows(key.kind):
            if vco_name(row) == key.name:
                return str(row["logicalId"])
        raise DraftError(self.missing(key))

    async def moved_group(self, key: ResourceKey) -> str | None:
        """How the object group *key* is no longer the one read; None when it is."""
        if not is_object_group(kind := key.kind):
            raise TypeError(f"{label_of(key)} is not an object group")
        rows = await list_object_groups(self.client, self.listing.enterprise_id, kind)
        names = {vco_id(row): vco_name(row) for row in rows}
        if (name := names.get(self.ids[key])) == key.name:
            return None
        if name is not None:
            change = "renamed"
        else:
            change = "replaced" if key.name in names.values() else "deleted"
        return f"{label_of(key)}: {change} {REOPEN}"

    def missing(self, key: ResourceKey, new: Iterable[ResourceKey] = ()) -> str:
        """That there is no *key*, and which names there are, *new* ones included."""
        added = (each.name for each in new if each.kind == key.kind)
        names = sorted({*(vco_name(row) for row in self._rows(key.kind)), *added})
        noun = kind_noun(key.kind)
        return f"no {noun} is named {key.name!r}; there is: {some_of(names)}"

    def snapshot(self) -> Snapshot:
        """What the lists show, and the objects read so far."""
        return self.listing.snapshot(
            self.catalogue, self._profiles, self._edges, self.listing.groups
        )

    def keep(
        self,
        read: Snapshot,
        ids: Mapping[ResourceKey, int],
        deleted: Collection[ResourceKey],
    ) -> None:
        """Take the objects of *read*, a later reading, and *ids*, as they are now."""
        self.ids = {k: n for k, n in {**self.ids, **ids}.items() if k not in deleted}
        self._profiles.update(read.profiles)
        self._edges.update(read.edges)
        now = read.object_groups
        self.listing = replace(
            self.listing,
            groups={
                kind: [
                    row
                    for name, row in (by_name(rows) | dict(now[kind])).items()
                    if ResourceKey(kind, name) not in deleted
                ]
                for kind, rows in self.listing.groups.items()
            },
        )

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

    async def _read_modules(self, key: ResourceKey, row: Mapping[str, Json]) -> None:
        own = self.listing.enterprise_id
        if key.kind == "Profile":
            self._profiles[key.name] = await read_profile(self.client, row, own)
        elif key.kind == "Edge":
            self._edges[key.name] = await read_edge(
                self.client, row, own, self._profiles
            )


class Managed(NamedTuple):
    """The objects that configuration files manage in one enterprise."""

    ids: frozenset[tuple[Kind, int]] = frozenset()
    pending: frozenset[ResourceKey] = frozenset()
    """The creates sent whose ID is not known yet, so found by name."""

    def holds(self, key: ResourceKey, number: int) -> bool:
        """Whether the files manage *key*'s object, which has the VCO ID *number*."""
        return (key.kind, number) in self.ids or key in self.pending


def managed_objects(state: Path, enterprise: uuid.UUID) -> Managed:
    """What the files whose state is under *state* manage in *enterprise*."""
    try:
        if not state.is_dir():
            raise DraftError(f"there is no state folder at {state}")
        targets = sorted(folder.name for folder in state.iterdir() if folder.is_dir())
        read = [read_state(state, target) for target in targets]
    except OSError as error:
        raise DraftError(f"cannot list {state}: {error.strerror}") from error
    except StateError as error:
        raise DraftError(str(error)) from error
    found = [target for target in read if target.enterprise == enterprise]
    if not found:
        raise DraftError(
            f"{state} holds no state of this enterprise; give the folder that apply is"
            " given as --state"
        )
    return Managed(
        frozenset(
            (key.kind, number) for target in found for key, number in target.ids.items()
        ),
        frozenset(key for target in found for key in target.pending),
    )
