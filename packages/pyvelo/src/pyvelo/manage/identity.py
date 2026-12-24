"""Finding a resource's VCO object by its recorded ID, else by name."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace

from pyvelo.core.json import Json
from pyvelo.manage.model import RESOURCES, ResourceKey
from pyvelo.manage.ownership import Kind
from pyvelo.manage.snapshot import (
    EdgeWire,
    ProfileWire,
    Snapshot,
    names_by_logical_id,
    vco_id,
    vco_name,
)


@dataclass(frozen=True)
class Found:
    """The object is there under the resource's name."""

    name: str


@dataclass(frozen=True)
class Renamed:
    """The object with the recorded ID now has another name."""

    old: str
    new: str


@dataclass(frozen=True)
class Replaced:
    """Another object has the name; ours may still exist under another name."""

    recorded: int
    found: int
    new: str | None
    """The name the object with the recorded ID now has; None if it was not found."""


@dataclass(frozen=True)
class Missing:
    """No object has the recorded ID."""


type Located = Found | Renamed | Replaced | Missing | None


type ConfiguredWire = ProfileWire | EdgeWire
type Wire = ConfiguredWire | dict[str, Json]


def wires_of(kind: Kind, snapshot: Snapshot) -> Mapping[str, Wire]:
    """The wires *snapshot* holds of *kind*, by name."""
    match kind:
        case "Profile":
            return snapshot.profiles
        case "Edge":
            return snapshot.edges
        case "AddressGroup":
            return snapshot.address_groups
        case "ServiceGroup":
            return snapshot.service_groups


def wire_of(snapshot: Snapshot, key: ResourceKey) -> Wire:
    """The wire *snapshot* holds for *key*; KeyError when it holds none."""
    return wires_of(key.kind, snapshot)[key.name]


def _record_of(wire: Wire) -> Mapping[str, Json]:
    return wire if isinstance(wire, dict) else wire.record


def _rows(kind: Kind, snapshot: Snapshot) -> Mapping[str, Mapping[str, Json]]:
    return {name: _record_of(wire) for name, wire in wires_of(kind, snapshot).items()}


def _name_with_id(rows: Mapping[str, Mapping[str, Json]], number: int) -> str | None:
    return next((name for name, row in rows.items() if vco_id(row) == number), None)


def wire_by_id(kind: Kind, snapshot: Snapshot, number: int) -> Wire | None:
    """The wire *snapshot* holds of *kind* with VCO ID *number*, or None."""
    name = _name_with_id(_rows(kind, snapshot), number)
    return None if name is None else wires_of(kind, snapshot)[name]


def ids_by_name(kind: Kind, snapshot: Snapshot) -> dict[str, int]:
    """The VCO ID of each object of *kind* in *snapshot*, by name."""
    return {name: vco_id(row) for name, row in _rows(kind, snapshot).items()}


def names_shown(kind: Kind, snapshot: Snapshot) -> frozenset[str]:
    """The names the VCO shows for *kind*'s objects, without names followed by ID."""
    return frozenset(vco_name(row) for row in _rows(kind, snapshot).values())


def _locate(
    key: ResourceKey,
    rows: Mapping[str, Mapping[str, Json]],
    ids: Mapping[ResourceKey, int],
) -> Located:
    recorded = ids.get(key)
    row = rows.get(key.name)
    if recorded is None:
        return None if row is None else Found(key.name)
    if row is not None and vco_id(row) != recorded:
        return Replaced(recorded, vco_id(row), _name_with_id(rows, recorded))
    if row is not None:
        name = vco_name(row)
        return Found(name) if name == key.name else Renamed(key.name, name)
    name = _name_with_id(rows, recorded)
    return Missing() if name is None else Renamed(key.name, name)


def locate(
    key: ResourceKey, snapshot: Snapshot, ids: Mapping[ResourceKey, int]
) -> Located:
    """Where *key*'s object is in *snapshot*; None if not recorded and not found.

    A recorded resource is found by its ID; an object under its name with another
    ID is a replacement, whether or not the recorded object is elsewhere. Objects
    are located in the snapshot as read, not as followed.
    """
    return _locate(key, _rows(key.kind, snapshot.as_read), ids)


def locate_all(
    keys: Iterable[ResourceKey], snapshot: Snapshot, ids: Mapping[ResourceKey, int]
) -> dict[ResourceKey, Located]:
    """Where each of *keys*' objects is in *snapshot*, as `locate` finds it."""
    rows = {kind: _rows(kind, snapshot.as_read) for kind in RESOURCES}
    return {key: _locate(key, rows[key.kind], ids) for key in keys}


def _recorded_names(
    kind: Kind, read: Snapshot, ids: Mapping[ResourceKey, int]
) -> dict[int, str]:
    """The recorded name of each object of *kind* renamed in the VCO, by its ID."""
    rows = _rows(kind, read)
    return {
        number: key.name
        for key, number in ids.items()
        if key.kind == kind and isinstance(_locate(key, rows, ids), Renamed)
    }


def _filed[W: Wire](
    wires: Mapping[str, W], recorded: Mapping[int, str]
) -> dict[str, W]:
    return {recorded.get(vco_id(_record_of(w)), name): w for name, w in wires.items()}


def _named_by_logical_id(
    names: Mapping[str, str], wires: Iterable[Wire], recorded: Mapping[int, str]
) -> dict[str, str]:
    moved = names_by_logical_id(
        {**row, "name": recorded[number]}
        for row in map(_record_of, wires)
        if (number := vco_id(row)) in recorded
    )
    return {**names, **moved}


def _on_recorded_profile(edge: EdgeWire, recorded: Mapping[int, str]) -> EdgeWire:
    profile = edge.profile
    name = None if profile is None else recorded.get(vco_id(profile.record))
    if profile is None or name is None:
        return edge
    return replace(
        edge, profile=replace(profile, record=profile.record | {"name": name})
    )


def followed(snapshot: Snapshot, ids: Mapping[ResourceKey, int]) -> Snapshot:
    """*snapshot*'s read with each renamed object under its recorded name alone.

    References to it (names by logical ID, an edge's profile) give the recorded
    name too; only the object's own record keeps the name the VCO shows.
    """
    read = snapshot.as_read
    profiles = _recorded_names("Profile", read, ids)
    edges = _recorded_names("Edge", read, ids)
    groups = _recorded_names("AddressGroup", read, ids)
    services = _recorded_names("ServiceGroup", read, ids)
    if not (profiles or edges or groups or services):
        return read
    return replace(
        read,
        profiles=_filed(read.profiles, profiles),
        edges={
            name: _on_recorded_profile(edge, profiles)
            for name, edge in _filed(read.edges, edges).items()
        },
        address_groups=_filed(read.address_groups, groups),
        service_groups=_filed(read.service_groups, services),
        edge_names=_named_by_logical_id(read.edge_names, read.edges.values(), edges),
        address_group_names=_named_by_logical_id(
            read.address_group_names, read.address_groups.values(), groups
        ),
        service_group_names=_named_by_logical_id(
            read.service_group_names, read.service_groups.values(), services
        ),
        raw=read,
    )
