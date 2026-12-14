"""Read a snapshot into user-model resources, holding what the model cannot state."""

import functools
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Protocol

from pydantic import BaseModel, TypeAdapter, ValidationError

from pyvelo.config import bindings
from pyvelo.config.bindings.base import Names, Read, Unrepresentable
from pyvelo.config.bindings.helpers import refusal
from pyvelo.config.bindings.resources import address_group_prefixes, profile_name
from pyvelo.config.flatten import FieldPath, Flat, flatten, render_path
from pyvelo.config.model import AddressGroup, Edge, Profile, Resource, ResourceKey
from pyvelo.config.model.edge import EdgeSegment
from pyvelo.config.model.profile import Segment
from pyvelo.config.plan import render_value, resource_order
from pyvelo.config.snapshot import EdgeWire, ProfileWire, Snapshot
from pyvelo.core.json import Json

NOT_READ: Final = "not read yet"
_FIXED: Final = ("kind", "name")


@dataclass(frozen=True)
class Observation:
    """A resource as read, and the paths that could not be read, with why."""

    value: Resource
    held: Mapping[FieldPath, str]


@functools.cache
def _adapter(kind: type[BaseModel], field: str) -> TypeAdapter[object]:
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
            parts[field] = _adapter(kind, field).validate_python(result)
        except ValidationError as error:
            held[(*at, field)] = refusal(error)
    return parts


def _assemble[M: BaseModel](
    kind: type[M],
    segment_kind: type[BaseModel] | None,
    fixed: Mapping[str, Json],
    fields: Mapping[str, Read[object]],
    by_segment: tuple[
        Mapping[str, Mapping[str, Read[object]]], Mapping[FieldPath, str]
    ],
) -> tuple[M, dict[FieldPath, str]]:
    segments, segment_held = by_segment
    held: dict[FieldPath, str] = dict(segment_held)
    parts = {**fixed, **_parts(kind, fields, (), held)}
    segment_parts = {
        name: _parts(segment_kind, results, ("segments", name), held)
        for name, results in segments.items()
        if segment_kind is not None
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


class _Bound(Protocol):
    field: str


class _SegmentBinding[W](_Bound, Protocol):
    def get(self, wire: W, names: Names) -> Read[Mapping[str, Read[object]]]: ...


def _checked[B: _Bound](
    registry: Sequence[B], kind: type[BaseModel], fixed: Sequence[str] = ()
) -> Sequence[B]:
    fields = [binding.field for binding in registry]
    unknown = sorted({f for f in fields if f not in kind.model_fields or f in fixed})
    repeated = sorted(f for f, count in Counter(fields).items() if count > 1)
    problems = [f"no field {f!r} to read into" for f in unknown]
    problems += [f"{f!r} is read by more than one binding" for f in repeated]
    if problems:
        raise ValueError(f"{kind.__name__} bindings: {'; '.join(problems)}")
    return registry


def _by_segment[W](
    registry: Sequence[_SegmentBinding[W]], wire: W, names: Names
) -> tuple[dict[str, dict[str, Read[object]]], dict[FieldPath, str]]:
    found: dict[str, dict[str, Read[object]]] = {}
    held: dict[FieldPath, str] = {}
    for binding in registry:
        results = binding.get(wire, names)
        if isinstance(results, Unrepresentable):
            _ = held.setdefault(("segments",), results.reason)
            continue
        for segment, result in results.items():
            found.setdefault(segment, {})[binding.field] = result
    return found, held


def read_profile(wire: ProfileWire, names: Names) -> Observation:
    """A profile as its registered bindings read it."""
    value, held = _assemble(
        Profile,
        Segment,
        {"kind": "Profile", "name": profile_name(wire)},
        {
            b.field: b.get(wire, names)
            for b in _checked(bindings.PROFILE, Profile, _FIXED)
        },
        _by_segment(_checked(bindings.PROFILE_SEGMENT, Segment), wire, names),
    )
    return Observation(value, held)


def read_edge(name: str, wire: EdgeWire, names: Names) -> Observation:
    """Edge *name* as its registered bindings read it."""
    value, held = _assemble(
        Edge,
        EdgeSegment,
        {"kind": "Edge", "name": name},
        {b.field: b.get(wire, names) for b in _checked(bindings.EDGE, Edge, _FIXED)},
        _by_segment(_checked(bindings.EDGE_SEGMENT, EdgeSegment), wire, names),
    )
    for guard in bindings.EDGE_GUARDS:
        if problem := guard(wire):
            return Observation(value, {(): problem.reason})
    return Observation(value, held)


def read_address_group(name: str, row: dict[str, Json]) -> Observation:
    """Address group *name* from its object row."""
    value, held = _assemble(
        AddressGroup,
        None,
        {"kind": "AddressGroup", "name": name},
        {"prefixes": address_group_prefixes(row)},
        ({}, {}),
    )
    return Observation(value, held)


def read_snapshot(snapshot: Snapshot) -> dict[ResourceKey, Observation]:
    """Every address group, profile and edge in *snapshot*, read."""
    names = Names.of(snapshot)
    found = {
        ResourceKey("AddressGroup", name): read_address_group(name, row)
        for name, row in snapshot.address_groups.items()
    }
    found |= {
        ResourceKey("Profile", name): read_profile(wire, names)
        for name, wire in snapshot.profiles.items()
    }
    found |= {
        ResourceKey("Edge", name): read_edge(name, wire, names)
        for name, wire in snapshot.edges.items()
    }
    return found


def _under(path: FieldPath, held: Mapping[FieldPath, str]) -> bool:
    return any(path[: len(prefix)] == prefix for prefix in held)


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
    yield f"{key.kind} {key.name}"
    for path, value in sorted(observed_flat(observation).leaves.items()):
        yield f"  {render_path(path)} = {render_value(value)}"
    for path, reason in sorted(observation.held.items()):
        yield f"  ? {render_path(path) or '(all)'}: {reason}"


def render_observations(observations: Mapping[ResourceKey, Observation]) -> str:
    """*observations* as text: a header per resource, a line per leaf or held path."""
    return "".join(
        f"{line}\n"
        for key in sorted(observations, key=resource_order)
        for line in _lines(key, observations[key])
    )
