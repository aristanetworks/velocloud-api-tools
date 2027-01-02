"""Read a snapshot into user-model resources, holding what the model cannot state."""

import dataclasses
import functools
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Final, NamedTuple

from pydantic import BaseModel, TypeAdapter, ValidationError
from pydantic.fields import FieldInfo

from pyvelo.core.json import Json
from pyvelo.manage import bindings
from pyvelo.manage.bindings.base import (
    FieldRead,
    FieldReader,
    Names,
    PerKey,
    Read,
    Unrepresentable,
    by_key,
)
from pyvelo.manage.bindings.edge_lan import EdgeLan, EdgeReadingField
from pyvelo.manage.bindings.edge_vlan_overrides_get import outlive_their_profile
from pyvelo.manage.bindings.helpers import refusal
from pyvelo.manage.bindings.vpn_get import hub_objects, shown_roles, shown_vpn
from pyvelo.manage.flatten import (
    FieldPath,
    Flat,
    flatten,
    in_path_order,
    name_order,
    render_path,
    render_value,
    shape_of,
    within,
)
from pyvelo.manage.identity import Wire, wire_of, wires_of
from pyvelo.manage.model import (
    RESOURCES,
    Edge,
    Profile,
    Resource,
    ResourceKey,
)
from pyvelo.manage.model.edge import EdgeSegment
from pyvelo.manage.model.edge_vlans import VlanOverride
from pyvelo.manage.model.profile import Segment
from pyvelo.manage.operations import Operation
from pyvelo.manage.ownership import KeyedMap, Kind, ObjectGroupKind, is_object_group
from pyvelo.manage.plan import resource_order
from pyvelo.manage.snapshot import EdgeWire, ProfileWire, Snapshot, vco_name
from pyvelo.manage.state import Building, Sending

NOT_READ: Final = "not read yet"


@dataclass(frozen=True)
class Observation:
    """A resource as read, and the paths that could not be read, with why."""

    value: Resource
    """Validated when nothing is held; otherwise built unvalidated from what was read: read it through observed_flat."""  # noqa: E501 (one-line docstring)
    held: Mapping[FieldPath, str]
    shown: frozenset[Operation] = frozenset()
    """The operations whose effect the reading already shows."""
    details: Mapping[FieldPath, str] = dataclasses.field(
        default_factory=dict[FieldPath, str]
    )
    """The paths that could not be read, with why, where `held` gives one reason for all."""  # noqa: E501 (one-line docstring)
    outgrown: Mapping[int, VlanOverride] = dataclasses.field(
        default_factory=dict[int, VlanOverride]
    )
    """The held take-overs of VLANs that the profile shares now, by VLAN ID."""
    own_port_rows: Mapping[str, frozenset[int]] = dataclasses.field(
        default_factory=dict[str, frozenset[int]]
    )
    """The VLANs in the row of each switched port an edge takes over, hidden or not."""
    outlive_profile: frozenset[int] = frozenset()
    """The VLANs of a profile that an edge can take over and still have read once they are gone."""  # noqa: E501 (one-line docstring)


type Seen = Mapping[ResourceKey, Observation]


def held_in(seen: Seen, key: ResourceKey) -> Mapping[FieldPath, str]:
    """The held fields of *key*, with why; none when it was not read."""
    return seen[key].held if key in seen else {}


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
            held[(*at, field)] = refusal(error, kind.model_fields[field].annotation)
    return parts


@dataclass(frozen=True)
class _Reads[T]:
    found: Mapping[str, T]
    held: Mapping[FieldPath, str]


type _Segments = _Reads[Mapping[str, Read[object]]]
type _Fields = _Reads[Read[object]]

_NO_SEGMENTS: Final[_Segments] = _Reads({}, {})


def _is_map(info: FieldInfo) -> bool:
    return isinstance(shape_of(info.annotation, info.metadata)[1], KeyedMap)


def _assemble[M: BaseModel](
    kind: type[M],
    fixed: Mapping[str, Json],
    fields: _Fields,
    segment_kind: type[BaseModel] | None = None,
    segments: _Segments = _NO_SEGMENTS,
) -> tuple[M, dict[FieldPath, str]]:
    held: dict[FieldPath, str] = {**fields.held, **segments.held}
    parts = {**fixed, **_parts(kind, fields.found, (), held)}
    segment_parts: dict[str, dict[str, object]] = {}
    if segment_kind is not None:
        segment_parts = {
            name: _parts(segment_kind, results, ("segments", name), held)
            for name, results in segments.found.items()
        }
    for name, info in kind.model_fields.items():
        if info.is_required() and name not in parts and (name,) not in held:
            held[(name,)] = NOT_READ
        if info.is_required() and (name,) in held and _is_map(info):
            parts[name] = {}
    if not held:
        try:
            whole = {**parts, "segments": segment_parts} if segment_parts else parts
            return kind.model_validate(whole), held
        except ValidationError as error:
            held[()] = refusal(error, kind)
    if segment_kind is not None and segment_parts:
        parts["segments"] = {
            name: segment_kind.model_construct(None, **own)
            for name, own in segment_parts.items()
        }
    return kind.model_construct(None, **parts), held


def _by_segment(by_field: Mapping[str, PerKey[object]]) -> _Segments:
    found: dict[str, dict[str, Read[object]]] = {}
    held: dict[FieldPath, str] = {}
    for field, results in by_field.items():
        if isinstance(results, Unrepresentable):
            _ = held.setdefault(("segments",), results.reason)
            continue
        keys = by_key(results)
        for segment in results:
            _ = found.setdefault(segment, {})
        for segment, result in keys.value.items():
            found[segment][field] = result
        held |= {("segments", s, field): r for s, r in keys.held.items()}
    return _Reads(found, held)


def _by_field[W](
    registry: Iterable[FieldReader[W, object]],
    read: Callable[[FieldReader[W, object]], FieldRead[Read[object]]],
) -> _Fields:
    found: dict[str, Read[object]] = {}
    held: dict[FieldPath, str] = {}
    for binding in registry:
        result = read(binding)
        found[binding.field] = result.value
        held |= {(binding.field, *path): r for path, r in result.held.items()}
    return _Reads(found, held)


def _edge_field(
    lan: EdgeLan, binding: FieldReader[EdgeWire, object]
) -> FieldRead[Read[object]]:
    """*binding*'s field, from the edge's one reading when it reads from there."""
    if isinstance(binding, EdgeReadingField):
        return binding.select(lan)
    return binding.read(lan.wire, lan.names)


def read_profile(
    wire: ProfileWire, names: Names, *, filed_as: str | None = None
) -> Observation:
    """A profile as its bindings read it; its shown roles under *filed_as* if given."""
    name = vco_name(wire.record)
    value, held = _assemble(
        Profile,
        {"kind": "Profile", "name": name},
        _by_field(bindings.PROFILE, lambda binding: binding.read(wire, names)),
        Segment,
        _by_segment({b.field: b.get(wire, names) for b in bindings.PROFILE_SEGMENT}),
    )
    key = ResourceKey("Profile", name if filed_as is None else filed_as)
    shown = shown_roles(key, hub_objects(wire, names))
    if refused := names.ignored_family_edges:
        return Observation(value, {(): refused}, shown, details=held)
    return Observation(value, held, shown, outlive_profile=outlive_their_profile(wire))


def read_edge(wire: EdgeWire, names: Names) -> Observation:
    """An edge as its registered bindings read it."""
    return read_edge_view(EdgeLan(wire, names))


def read_edge_view(lan: EdgeLan) -> Observation:
    """Read an edge using the same original rows as the writer."""
    wire, names = lan.wire, lan.names
    value, held = _assemble(
        Edge,
        {"kind": "Edge", "name": vco_name(wire.record)},
        _by_field(bindings.EDGE, functools.partial(_edge_field, lan)),
        EdgeSegment,
        _by_segment({b.field: b.get(wire, names) for b in bindings.EDGE_SEGMENT}),
    )
    for guard in bindings.EDGE_GUARDS:
        if problem := guard(wire):
            return Observation(value, {(): problem.reason}, details=held)
    return Observation(
        value, held, outgrown=lan.outgrown, own_port_rows=lan.own_port_rows
    )


def read_object_group(
    kind: ObjectGroupKind, row: dict[str, Json], names: Names
) -> Observation:
    """An object group of *kind* as its registered reading reads its object row."""
    reading = bindings.OBJECT_GROUPS[kind]
    value, held = _assemble(
        RESOURCES[kind],
        {"kind": kind, "name": vco_name(row)},
        _Reads(reading.fields(row, names), {}),
    )
    if held and reading.held_whole:
        return Observation(value, {(): "; ".join(dict.fromkeys(held.values()))})
    return Observation(value, held)


def _read(kind: Kind, filed_as: str, wire: Wire, names: Names) -> Observation:
    if isinstance(wire, ProfileWire):
        return read_profile(wire, names, filed_as=filed_as)
    if isinstance(wire, EdgeWire):
        return read_edge(wire, names)
    if not is_object_group(kind):
        raise TypeError(f"{kind} {filed_as!r} is held as an object row")
    return read_object_group(kind, wire, names)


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


def observed_flat(observation: Observation | None) -> Flat:
    """The observed leaves not under a held path; none when it was not read."""
    if observation is None or () in observation.held:
        return Flat({}, frozenset())
    held = observation.held
    flat = flatten(observation.value)
    return Flat(
        {p: v for p, v in flat.leaves.items() if not within(p, held)},
        frozenset(p for p in flat.fixed if not within(p, held)),
    )


def is_read_on(edge: Observation, profile: str) -> bool:
    """Whether *edge* is on *profile*; not when its profile could not be read."""
    return observed_flat(edge).leaves.get(("profile",)) == profile


def building_of(
    observation: Observation | None, sending: Sending | None = None
) -> Building:
    """A building file of *observation*'s leaves, empty when it was not read."""
    return Building(observed_flat(observation).leaves, sending)


type Holds = Mapping[ResourceKey, Mapping[FieldPath, str]]
"""The paths each resource's reading holds, with why."""


def holds_of(seen: Seen) -> Holds:
    """The paths each resource's reading holds, for those that hold any."""
    return {key: o.held for key, o in seen.items() if o.held}


def observed_flats(seen: Seen) -> dict[ResourceKey, Flat]:
    """Each resource's `observed_flat`."""
    return {key: observed_flat(o) for key, o in seen.items()}


class RoleDifference(NamedTuple):
    """A hub whose backhaul role differs from its segment's backhaul list."""

    segment: str
    hub: str
    has_role: bool


def role_differences(
    key: ResourceKey, observation: Observation
) -> Iterator[RoleDifference]:
    """Each hub of the profile *key* whose backhaul role differs from the list."""
    if not isinstance(observation.value, Profile):
        return
    for name, segment in sorted(
        observation.value.segments.items(), key=lambda item: name_order(item[0])
    ):
        if within(("segments", name, "vpn", "backhaul"), observation.held):
            continue
        listed = {*segment.vpn.backhaul} if segment.vpn is not None else set[str]()
        having = {*shown_vpn(observation.shown, key, name).backhaul}
        for hub in sorted(listed ^ having):
            yield RoleDifference(name, hub, hub in having)


def _lines(key: ResourceKey, observation: Observation) -> Iterator[str]:
    yield key.label
    for path, value in in_path_order(observed_flat(observation).leaves):
        yield f"  {render_path(path)} = {render_value(value)}"
    for held, reason in in_path_order(observation.held):
        yield f"  ? {render_path(held) or '(all)'}: {reason}"
    for segment, hub, has in role_differences(key, observation):
        path: FieldPath = ("segments", segment, "vpn", "backhaul")
        differs = "has the backhaul role" if has else "lacks the backhaul role"
        listed = "is not listed" if has else "is listed"
        yield f"  ! {render_path(path)}: {hub} {differs} but {listed}"


def render_observations(observations: Seen) -> str:
    """*observations* as text: a header per resource, a line per leaf or held path."""
    return "".join(
        f"{line}\n"
        for key in sorted(observations, key=resource_order)
        for line in _lines(key, observations[key])
    )
