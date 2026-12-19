"""Read a snapshot into user-model resources, holding what the model cannot state."""

import functools
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Final

from pydantic import BaseModel, TypeAdapter, ValidationError

from pyvelo.config import bindings
from pyvelo.config.bindings.base import Names, Read, Unrepresentable
from pyvelo.config.bindings.helpers import refusal
from pyvelo.config.bindings.vpn_get import hub_objects, shown_roles
from pyvelo.config.flatten import (
    FieldPath,
    Flat,
    flatten,
    render_path,
    render_value,
    within,
)
from pyvelo.config.identity import Wire, wire_of, wires_of
from pyvelo.config.model import (
    RESOURCES,
    Edge,
    Profile,
    Resource,
    ResourceKey,
)
from pyvelo.config.model.edge import EdgeSegment
from pyvelo.config.model.profile import Segment
from pyvelo.config.operations import Operation
from pyvelo.config.ownership import Kind, ObjectGroupKind, is_object_group
from pyvelo.config.plan import resource_order
from pyvelo.config.snapshot import EdgeWire, ProfileWire, Snapshot, vco_name
from pyvelo.config.state import Building, Sending
from pyvelo.core.json import Json

NOT_READ: Final = "not read yet"


@dataclass(frozen=True)
class Observation:
    """A resource as read, and the paths that could not be read, with why."""

    value: Resource
    """Validated when nothing is held; otherwise built unvalidated from what was read: read it through observed_flat."""  # noqa: E501 (one-line docstring)
    held: Mapping[FieldPath, str]
    shown: frozenset[Operation] = frozenset()
    """The operations whose effect the reading already shows."""


type Seen = Mapping[ResourceKey, Observation]


@functools.cache
def field_adapter(kind: type[BaseModel], field: str) -> TypeAdapter[object]:
    """The adapter that validates *kind*'s field *field*."""
    return TypeAdapter[object](kind.model_fields[field].rebuild_annotation())


def _parts(
    kind: type[BaseModel],
    results: Mapping[str, Read[object]],
    at: FieldPath,
    held: dict[FieldPath, str],
) -> dict[str, object]:
    parts: dict[str, object] = {}
    for field, result in results.items():
        if isinstance(result, Unrepresentable):
            held[(*at, field)] = result.reason
            continue
        try:
            parts[field] = field_adapter(kind, field).validate_python(result)
        except ValidationError as error:
            held[(*at, field)] = refusal(error)
    return parts


@dataclass(frozen=True)
class _Segments:
    found: Mapping[str, Mapping[str, Read[object]]]
    held: Mapping[FieldPath, str]


_NO_SEGMENTS: Final = _Segments({}, {})


def _assemble[M: BaseModel](
    kind: type[M],
    fixed: Mapping[str, Json],
    fields: Mapping[str, Read[object]],
    segment_kind: type[BaseModel] | None = None,
    segments: _Segments = _NO_SEGMENTS,
) -> tuple[M, dict[FieldPath, str]]:
    held: dict[FieldPath, str] = dict(segments.held)
    parts = {**fixed, **_parts(kind, fields, (), held)}
    segment_parts: dict[str, dict[str, object]] = {}
    if segment_kind is not None:
        segment_parts = {
            name: _parts(segment_kind, results, ("segments", name), held)
            for name, results in segments.found.items()
        }
    for name, info in kind.model_fields.items():
        if info.is_required() and name not in parts and (name,) not in held:
            held[(name,)] = NOT_READ
    if not held:
        try:
            whole = {**parts, "segments": segment_parts} if segment_parts else parts
            return kind.model_validate(whole), held
        except ValidationError as error:
            held[()] = refusal(error)
    if segment_kind is not None and segment_parts:
        parts["segments"] = {
            name: segment_kind.model_construct(None, **own)
            for name, own in segment_parts.items()
        }
    return kind.model_construct(None, **parts), held


def _by_segment(
    by_field: Mapping[str, Read[Mapping[str, Read[object]]]],
) -> _Segments:
    found: dict[str, dict[str, Read[object]]] = {}
    held: dict[FieldPath, str] = {}
    for field, results in by_field.items():
        if isinstance(results, Unrepresentable):
            _ = held.setdefault(("segments",), results.reason)
            continue
        for segment, result in results.items():
            found.setdefault(segment, {})[field] = result
    return _Segments(found, held)


def read_profile(
    wire: ProfileWire, names: Names, *, filed_as: str | None = None
) -> Observation:
    """A profile as its bindings read it; its shown roles under *filed_as* if given."""
    name = vco_name(wire.record)
    value, held = _assemble(
        Profile,
        {"kind": "Profile", "name": name},
        {b.field: b.get(wire, names) for b in bindings.PROFILE},
        Segment,
        _by_segment({b.field: b.get(wire, names) for b in bindings.PROFILE_SEGMENT}),
    )
    key = ResourceKey("Profile", name if filed_as is None else filed_as)
    shown = shown_roles(key, hub_objects(wire, names))
    if refused := names.ignored_family_edges:
        return Observation(value, {(): refused}, shown)
    return Observation(value, held, shown)


def read_edge(wire: EdgeWire, names: Names) -> Observation:
    """An edge as its registered bindings read it."""
    value, held = _assemble(
        Edge,
        {"kind": "Edge", "name": vco_name(wire.record)},
        {b.field: b.get(wire, names) for b in bindings.EDGE},
        EdgeSegment,
        _by_segment({b.field: b.get(wire, names) for b in bindings.EDGE_SEGMENT}),
    )
    for guard in bindings.EDGE_GUARDS:
        if problem := guard(wire):
            return Observation(value, {(): problem.reason})
    return Observation(value, held)


_HELD_WHOLE: Final[frozenset[ObjectGroupKind]] = frozenset({"ServiceGroup"})
"""Kinds a reading holds whole when any field is held: one stored list feeds all."""


def _read_object_group(
    kind: ObjectGroupKind, row: dict[str, Json], names: Names
) -> Observation:
    value, held = _assemble(
        RESOURCES[kind],
        {"kind": kind, "name": vco_name(row)},
        {b.field: b.get(row, names) for b in bindings.OBJECT_GROUPS[kind]},
    )
    if held and kind in _HELD_WHOLE:
        return Observation(value, {(): "; ".join(dict.fromkeys(held.values()))})
    return Observation(value, held)


def read_address_group(row: dict[str, Json], names: Names) -> Observation:
    """An address group as its registered bindings read its object row."""
    return _read_object_group("AddressGroup", row, names)


def read_service_group(row: dict[str, Json], names: Names) -> Observation:
    """A service group as its bindings read its row; held whole if a part is held."""
    return _read_object_group("ServiceGroup", row, names)


def _read(kind: Kind, filed_as: str, wire: Wire, names: Names) -> Observation:
    if isinstance(wire, ProfileWire):
        return read_profile(wire, names, filed_as=filed_as)
    if isinstance(wire, EdgeWire):
        return read_edge(wire, names)
    if not is_object_group(kind):
        raise TypeError(f"{kind} {filed_as!r} is held as an object row")
    return _read_object_group(kind, wire, names)


def read_resource(
    snapshot: Snapshot, key: ResourceKey, names: Names
) -> Observation | None:
    """*key*'s object in *snapshot*, read with its *names*; None if it holds none."""
    try:
        wire = wire_of(snapshot, key)
    except KeyError:
        return None
    return _read(key.kind, key.name, wire, names)


def read_snapshot(snapshot: Snapshot) -> dict[ResourceKey, Observation]:
    """Every object group, profile and edge in *snapshot*, read."""
    names = Names.of(snapshot)
    return {
        ResourceKey(kind, name): _read(kind, name, wire, names)
        for kind in RESOURCES
        for name, wire in wires_of(kind, snapshot).items()
    }


def observed_flat(observation: Observation) -> Flat:
    """The leaves of the observed value, minus those under a held path."""
    held = observation.held
    if () in held:
        return Flat({}, frozenset())
    flat = flatten(observation.value)
    return Flat(
        {p: v for p, v in flat.leaves.items() if not within(p, held)},
        frozenset(p for p in flat.fixed if not within(p, held)),
    )


def building_of(
    observation: Observation | None, sending: Sending | None = None
) -> Building:
    """A building file of *observation*'s leaves, empty when it was not read."""
    leaves = {} if observation is None else observed_flat(observation).leaves
    return Building(leaves, sending)


type Holds = Mapping[ResourceKey, Mapping[FieldPath, str]]
"""The paths each resource's reading holds, with why."""


def holds_of(seen: Seen) -> Holds:
    """The paths each resource's reading holds, for those that hold any."""
    return {key: o.held for key, o in seen.items() if o.held}


def observed_flats(seen: Seen) -> dict[ResourceKey, Flat]:
    """Each resource's `observed_flat`."""
    return {key: observed_flat(o) for key, o in seen.items()}


def _lines(key: ResourceKey, observation: Observation) -> Iterator[str]:
    yield key.label
    for path, value in sorted(observed_flat(observation).leaves.items()):
        yield f"  {render_path(path)} = {render_value(value)}"
    for path, reason in sorted(observation.held.items()):
        yield f"  ? {render_path(path) or '(all)'}: {reason}"


def render_observations(observations: Seen) -> str:
    """*observations* as text: a header per resource, a line per leaf or held path."""
    return "".join(
        f"{line}\n"
        for key in sorted(observations, key=resource_order)
        for line in _lines(key, observations[key])
    )
