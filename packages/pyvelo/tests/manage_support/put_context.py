import functools
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final, NamedTuple

from hypothesis import HealthCheck, settings
from lab_stages import FIXTURES, Stage, snapshot
from pyvelo.config import bindings, identity
from pyvelo.config.bindings.base import Names, Read, Unrepresentable
from pyvelo.config.bindings.desired import Desired
from pyvelo.config.bindings.module_writes import put_source
from pyvelo.config.bindings.puts import ResourcePut, SegmentPut
from pyvelo.config.identity import Wire
from pyvelo.config.model import ResourceKey
from pyvelo.config.model.edge import Edge
from pyvelo.config.model.edge_overrides import EdgeOverrides, PortOverride
from pyvelo.config.snapshot import EdgeWire, ProfileWire

type AnyPut = ResourcePut[Any] | SegmentPut[Any, Any]

LAWS: Final = settings(
    max_examples=settings().max_examples
    if settings.get_current_profile_name() == "deep"
    else 10,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)
VERSION: Final = "1797198871164"
REGISTRIES: Final = {
    kind: (*r.resource, *r.segment) for kind, r in bindings.BY_KIND.items()
}


@functools.cache
def desired_at(stage: str, root: Path = FIXTURES) -> Desired:
    return Desired.of(snapshot(stage, root), version=VERSION, comment_stamp=None)


def taking_over(edge: Edge, **ports: PortOverride) -> Edge:
    interfaces = {p: i for p, i in edge.interfaces.items() if p not in ports}
    overrides = EdgeOverrides(interfaces=ports)
    return edge.model_copy(update={"interfaces": interfaces, "overrides": overrides})


def written_at(stage: str, wire: EdgeWire, edge: Edge) -> EdgeWire:
    return put_source(wire, "deviceSettings", edge, desired_at(stage))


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
    return identity.wire_of(snapshot(stage, root), key)


class Readings(NamedTuple):
    resource: dict[str, Read[object]]
    segment: dict[str, Read[Mapping[str, Read[object]]]]

    def held(self) -> frozenset[str]:
        unread = {f for f, r in self.resource.items() if isinstance(r, Unrepresentable)}
        return frozenset(unread) | {
            f
            for f, r in self.segment.items()
            if isinstance(r, Unrepresentable)
            or any(isinstance(v, Unrepresentable) for v in r.values())
        }


def readings(wire: Wire, names: Names) -> Readings:
    if isinstance(wire, ProfileWire):
        return Readings(
            {b.field: b.get(wire, names) for b in bindings.PROFILE},
            {b.field: b.get(wire, names) for b in bindings.PROFILE_SEGMENT},
        )
    if isinstance(wire, EdgeWire):
        return Readings(
            {b.field: b.read(wire, names).value for b in bindings.EDGE},
            {b.field: b.get(wire, names) for b in bindings.EDGE_SEGMENT},
        )
    return Readings({b.field: b.get(wire, names) for b in bindings.ADDRESS_GROUP}, {})


@functools.cache
def held_skips(stage: Stage) -> frozenset[tuple[ResourceKey, str]]:
    found: set[tuple[ResourceKey, str]] = set()
    for key in resources_at(stage[1], stage[0]):
        wire = wire_of(stage[1], key, stage[0])
        registry = REGISTRIES[key.kind]
        fields = readings(wire, names_at(stage[1], stage[0])).held()
        held = {b.source for b in registry if b.field in fields}
        found |= {(key, b.field) for b in registry if b.source in held}
    return frozenset(found)
