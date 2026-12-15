"""Finding a resource's VCO object by its recorded ID, else by name."""

from collections.abc import Mapping
from dataclasses import dataclass

from pyvelo.config.model import ResourceKey
from pyvelo.config.ownership import Kind
from pyvelo.config.snapshot import EdgeWire, ProfileWire, Snapshot, vco_id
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
class Missing:
    """No object has the recorded ID."""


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


def locate(
    key: ResourceKey, snapshot: Snapshot, ids: Mapping[ResourceKey, int]
) -> Found | Renamed | Missing | None:
    """Where *key*'s object is in *snapshot*; None if not recorded and not found."""
    found = ids_by_name(key.kind, snapshot)
    recorded = ids.get(key)
    if recorded is None:
        return Found(key.name) if key.name in found else None
    for name, number in found.items():
        if number == recorded:
            return Found(name) if name == key.name else Renamed(key.name, name)
    return Missing()
