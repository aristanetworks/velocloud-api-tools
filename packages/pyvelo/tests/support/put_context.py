import functools
from pathlib import Path
from typing import Any, Final

from lab_stages import FIXTURES, snapshot
from pyvelo.config import bindings
from pyvelo.config.bindings.base import Names, SegmentBinding, Unrepresentable
from pyvelo.config.bindings.desired import Desired
from pyvelo.config.model import ResourceKey
from pyvelo.config.snapshot import EdgeWire, ProfileWire
from pyvelo.core.json import Json

type Wire = ProfileWire | EdgeWire | dict[str, Json]
type Stage = tuple[Path, str]

VERSION: Final = "1797198871164"
REGISTRIES: Final = {
    "Profile": (*bindings.PROFILE, *bindings.PROFILE_SEGMENT),
    "Edge": (*bindings.EDGE, *bindings.EDGE_SEGMENT),
    "AddressGroup": bindings.ADDRESS_GROUP,
}


@functools.cache
def desired_at(stage: str, root: Path = FIXTURES) -> Desired:
    return Desired.of(snapshot(stage, root), version=VERSION)


@functools.cache
def names_at(stage: str, root: Path = FIXTURES) -> Names:
    return Names.of(snapshot(stage, root))


@functools.cache
def resources_at(stage: str, root: Path = FIXTURES) -> tuple[ResourceKey, ...]:
    found = snapshot(stage, root)
    return (
        *(ResourceKey("AddressGroup", name) for name in found.address_groups),
        *(ResourceKey("Profile", name) for name in found.profiles),
        *(ResourceKey("Edge", name) for name in found.edges),
    )


def wire_of(stage: str, key: ResourceKey, root: Path = FIXTURES) -> Wire:
    found = snapshot(stage, root)
    match key.kind:
        case "Profile":
            return found.profiles[key.name]
        case "Edge":
            return found.edges[key.name]
        case "AddressGroup":
            return found.address_groups[key.name]


def holds(binding: Any, wire: Wire, stage: Stage) -> bool:
    found = binding.get(wire, names_at(stage[1], stage[0]))
    if isinstance(found, Unrepresentable):
        return True
    return isinstance(binding, SegmentBinding) and any(
        isinstance(v, Unrepresentable) for v in found.values()
    )


@functools.cache
def held_skips(stage: Stage) -> frozenset[tuple[ResourceKey, str]]:
    found: set[tuple[ResourceKey, str]] = set()
    for key in resources_at(stage[1], stage[0]):
        wire = wire_of(stage[1], key, stage[0])
        registry = REGISTRIES[key.kind]
        held = {b.source for b in registry if holds(b, wire, stage)}
        found |= {(key, b.field) for b in registry if b.source in held}
    return frozenset(found)
