"""Finding a resource's VCO object by its recorded ID, else by name."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace

from pyvelo.config.model import RESOURCES, ResourceKey
from pyvelo.config.ownership import Kind
from pyvelo.config.snapshot import EdgeWire, ProfileWire, Snapshot, vco_id, vco_name
from pyvelo.core.json import Json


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


def wire_of(snapshot: Snapshot, key: ResourceKey) -> Wire:
    """The wire *snapshot* holds for *key*; KeyError when it holds none."""
    return wires_of(key.kind, snapshot)[key.name]


def _rows(kind: Kind, snapshot: Snapshot) -> Mapping[str, Mapping[str, Json]]:
    return {
        name: wire if isinstance(wire, dict) else wire.record
        for name, wire in wires_of(kind, snapshot).items()
    }


def ids_by_name(kind: Kind, snapshot: Snapshot) -> dict[str, int]:
    """The VCO ID of each object of *kind* in *snapshot*, by name."""
    return {name: vco_id(row) for name, row in _rows(kind, snapshot).items()}


def names_shown(kind: Kind, snapshot: Snapshot) -> frozenset[str]:
    """The names the VCO shows for *kind*'s objects, without names followed by ID."""
    return frozenset(vco_name(row) for row in _rows(kind, snapshot).values())


def on_id_lines(
    snapshot: Snapshot, ids: Mapping[ResourceKey, int]
) -> frozenset[ResourceKey]:
    """Each object in *snapshot*, under every name it has, whose ID is on an ID line."""
    lines = {(key.kind, number) for key, number in ids.items()}
    return frozenset(
        ResourceKey(kind, name)
        for kind in RESOURCES
        for name, number in ids_by_name(kind, snapshot).items()
        if (kind, number) in lines
    )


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
        return Replaced(recorded, vco_id(row))
    if row is not None:
        name = vco_name(row)
        return Found(name) if name == key.name else Renamed(key.name, name)
    for name, other in rows.items():
        if vco_id(other) == recorded:
            return Renamed(key.name, name)
    return Missing()


def locate(
    key: ResourceKey, snapshot: Snapshot, ids: Mapping[ResourceKey, int]
) -> Located:
    """Where *key*'s object is in *snapshot*; None if not recorded and not found.

    A recorded resource is found by its ID; an object under its name with another
    ID is a replacement, whether or not the recorded object is elsewhere.
    """
    return _locate(key, _rows(key.kind, snapshot), ids)


def locate_all(
    keys: Iterable[ResourceKey], snapshot: Snapshot, ids: Mapping[ResourceKey, int]
) -> dict[ResourceKey, Located]:
    """Where each of *keys*' objects is in *snapshot*, as `locate` finds it."""
    rows = {kind: _rows(kind, snapshot) for kind in RESOURCES}
    return {key: _locate(key, rows[key.kind], ids) for key in keys}


def _aliased[W](
    wires: Mapping[str, W],
    kind: Kind,
    snapshot: Snapshot,
    ids: Mapping[ResourceKey, int],
) -> Mapping[str, W]:
    rows = _rows(kind, snapshot)
    aliases = {
        key.name: wires[found.new]
        for key in ids
        if key.kind == kind and isinstance(found := _locate(key, rows, ids), Renamed)
    }
    return {**wires, **aliases} if aliases else wires


def followed(snapshot: Snapshot, ids: Mapping[ResourceKey, int]) -> Snapshot:
    """*snapshot* plus each renamed object under the name its ID line records."""
    return replace(
        snapshot,
        profiles=_aliased(snapshot.profiles, "Profile", snapshot, ids),
        edges=_aliased(snapshot.edges, "Edge", snapshot, ids),
        address_groups=_aliased(snapshot.address_groups, "AddressGroup", snapshot, ids),
    )
