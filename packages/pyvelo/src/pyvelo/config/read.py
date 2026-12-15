"""Read a snapshot into user-model resources, holding what the model cannot state."""

import dataclasses
import functools
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Final

from pydantic import BaseModel, TypeAdapter, ValidationError

from pyvelo.config import bindings
from pyvelo.config.bindings.base import Names, Read, Unrepresentable
from pyvelo.config.bindings.helpers import refusal
from pyvelo.config.bindings.resources_get import profile_name
from pyvelo.config.bindings.vpn_get import hub_objects
from pyvelo.config.flatten import (
    FieldPath,
    Flat,
    flatten,
    render_path,
    render_value,
    starts_with,
)
from pyvelo.config.model import AddressGroup, Edge, Profile, Resource, ResourceKey
from pyvelo.config.model.edge import EdgeSegment
from pyvelo.config.model.profile import Segment
from pyvelo.config.plan import resource_order
from pyvelo.config.snapshot import EdgeWire, ProfileWire, Snapshot
from pyvelo.core.json import Json

NOT_READ: Final = "not read yet"


@dataclass(frozen=True)
class Observation:
    """A resource as read, and the paths that could not be read, with why."""

    value: Resource
    """Validated when nothing is held; otherwise built unvalidated from what was read: read it through observed_flat."""  # noqa: E501 (one-line docstring)
    held: Mapping[FieldPath, str]
    hub_objects: Mapping[tuple[str, str], bool] = dataclasses.field(
        default_factory=dict
    )
    """A profile's edgeHub objects, by segment and hub: whether each has backhaul."""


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


def read_profile(wire: ProfileWire, names: Names) -> Observation:
    """A profile as its registered bindings read it."""
    value, held = _assemble(
        Profile,
        {"kind": "Profile", "name": profile_name(wire)},
        {b.field: b.get(wire, names) for b in bindings.PROFILE},
        Segment,
        _by_segment({b.field: b.get(wire, names) for b in bindings.PROFILE_SEGMENT}),
    )
    return Observation(value, held, hub_objects(wire, names))


def read_edge(name: str, wire: EdgeWire, names: Names) -> Observation:
    """Edge *name* as its registered bindings read it."""
    value, held = _assemble(
        Edge,
        {"kind": "Edge", "name": name},
        {b.field: b.get(wire, names) for b in bindings.EDGE},
        EdgeSegment,
        _by_segment({b.field: b.get(wire, names) for b in bindings.EDGE_SEGMENT}),
    )
    for guard in bindings.EDGE_GUARDS:
        if problem := guard(wire):
            return Observation(value, {(): problem.reason})
    return Observation(value, held)


def read_address_group(name: str, row: dict[str, Json], names: Names) -> Observation:
    """Address group *name* as its registered bindings read its object row."""
    value, held = _assemble(
        AddressGroup,
        {"kind": "AddressGroup", "name": name},
        {b.field: b.get(row, names) for b in bindings.ADDRESS_GROUP},
    )
    return Observation(value, held)


def _read(snapshot: Snapshot, names: Names, key: ResourceKey) -> Observation | None:
    match key.kind:
        case "AddressGroup":
            row = snapshot.address_groups.get(key.name)
            return None if row is None else read_address_group(key.name, row, names)
        case "Profile":
            wire = snapshot.profiles.get(key.name)
            return None if wire is None else read_profile(wire, names)
        case "Edge":
            edge = snapshot.edges.get(key.name)
            return None if edge is None else read_edge(key.name, edge, names)


def read_resource(snapshot: Snapshot, key: ResourceKey) -> Observation | None:
    """*key*'s object in *snapshot*, read; None if it holds none."""
    return _read(snapshot, Names.of(snapshot), key)


def read_snapshot(snapshot: Snapshot) -> dict[ResourceKey, Observation]:
    """Every address group, profile and edge in *snapshot*, read."""
    names = Names.of(snapshot)
    keys = [
        *(ResourceKey("AddressGroup", name) for name in snapshot.address_groups),
        *(ResourceKey("Profile", name) for name in snapshot.profiles),
        *(ResourceKey("Edge", name) for name in snapshot.edges),
    ]
    return {
        key: observation
        for key in keys
        if (observation := _read(snapshot, names, key)) is not None
    }


def _under(path: FieldPath, held: Mapping[FieldPath, str]) -> bool:
    return any(starts_with(path, prefix) for prefix in held)


def observed_flat(observation: Observation) -> Flat:
    """The leaves of the observed value, minus those under a held path."""
    held = observation.held
    if () in held:
        return Flat({}, frozenset())
    flat = flatten(observation.value)
    return Flat(
        {p: v for p, v in flat.leaves.items() if not _under(p, held)},
        frozenset(p for p in flat.fixed if not _under(p, held)),
    )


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
