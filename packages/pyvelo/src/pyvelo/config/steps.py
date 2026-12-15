"""A resource's comparison as steps.

Step: one operation (a Call) or one module write (a Write), in the build or the
remove phase. A binding field is the field one binding reads (`segments.<name>.<field>`
under segments); its source is the module or record it lives in. A creation write
carries the source's creation defaults and no user changes.
"""

from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, replace
from typing import Final

from pyvelo.config import bindings
from pyvelo.config import operations as ops
from pyvelo.config.bindings.base import Source
from pyvelo.config.bindings.resources_ops import (
    CREATION_CALLS,
    CREATION_WRITES,
    FieldOperations,
    assign_operations,
    create_operation,
    delete_operation,
    licence_operations,
    prefix_operations,
)
from pyvelo.config.bindings.vpn_ops import vpn_operations
from pyvelo.config.compare import Action, FieldChange, FieldOutcome, ResourceComparison
from pyvelo.config.flatten import FieldPath, render_path
from pyvelo.config.model import Resource, ResourceKey
from pyvelo.config.operations import Operation, Phase, Refused, phase_of
from pyvelo.config.ownership import Kind
from pyvelo.config.read import Observation
from pyvelo.core.json import ABSENT

SOURCE_ORDER: Final = ("deviceSettings", "QOS", "firewall")
FIELD_OPERATIONS: Final[Mapping[tuple[Kind, str], FieldOperations]] = {
    ("Edge", "profile"): assign_operations,
    ("Edge", "licence"): licence_operations,
    ("AddressGroup", "prefixes"): prefix_operations,
    ("Profile", "vpn"): vpn_operations,
}
_SOURCES: Final[Mapping[Kind, tuple[Mapping[str, Source], Mapping[str, Source]]]] = {
    "Profile": (
        {b.field: b.source for b in bindings.PROFILE},
        {b.field: b.source for b in bindings.PROFILE_SEGMENT},
    ),
    "Edge": (
        {b.field: b.source for b in bindings.EDGE},
        {b.field: b.source for b in bindings.EDGE_SEGMENT},
    ),
    "AddressGroup": ({b.field: b.source for b in bindings.ADDRESS_GROUP}, {}),
}
_UNBOUND: Final = frozenset({"kind", "name", "version"})
_OPERATED: Final = frozenset({"record", "object"})


@dataclass(frozen=True)
class Call:
    """One operation."""

    operation: Operation

    @property
    def resource(self) -> ResourceKey:
        """The resource the operation acts on."""
        return self.operation.resource

    @property
    def phase(self) -> Phase:
        """Whether the operation builds or removes."""
        return phase_of(self.operation)


@dataclass(frozen=True)
class Write:
    """One write of a resource's module with these changes."""

    resource: ResourceKey
    source: Source
    changes: tuple[FieldChange, ...]
    phase: Phase
    creation: bool = False


type Step = Call | Write


@dataclass(frozen=True)
class ResourceSteps:
    """One resource's steps per phase, and the changes held or refused."""

    build: tuple[Step, ...]
    remove: tuple[Step, ...]
    held: tuple[FieldChange, ...]
    refused: tuple[Refused, ...]


def binding_field(path: FieldPath) -> FieldPath:
    """The field of the binding that reads *path*."""
    return path[:3] if path[:1] == ("segments",) else path[:1]


def source_of(kind: Kind, field: FieldPath) -> Source | None:
    """The source of the binding field *field*; None for identity and whole segments."""
    if not field or (field[:1] == ("segments",) and not field[2:]):
        return None
    if field[:1] == ("segments",):
        return _SOURCES[kind][1][field[2]]
    if field[0] in _UNBOUND:
        return None
    return _SOURCES[kind][0][field[0]]


def _value(resource: Resource | None, field: FieldPath) -> object:
    if resource is None:
        return None
    if field[:1] != ("segments",):
        return getattr(resource, field[0], None)
    segments: Mapping[str, object] = getattr(resource, "segments", None) or {}
    return getattr(segments.get(field[1]), field[2], None)


def holding(
    kind: Kind, held: Iterable[FieldPath], source: Source | None
) -> FieldPath | None:
    """The first of *held* that holds *source*; one with no source holds every one."""
    return next(
        (p for p in held if source_of(kind, binding_field(p)) in {None, source}), None
    )


def _operations(
    key: ResourceKey,
    desired: Resource | None,
    observed: Observation | None,
    fields: Collection[FieldPath],
) -> dict[FieldPath, list[Operation | Refused]]:
    seen = observed.value if observed is not None else None
    found: dict[FieldPath, list[Operation | Refused]] = {}
    for field in sorted(fields):
        entry = FIELD_OPERATIONS.get((key.kind, field[-1]))
        if entry is not None:
            segment = field[1] if field[0] == "segments" else None
            before, after = _value(seen, field), _value(desired, field)
            found[field] = entry(key, segment, before, after)
    return found


def creation_steps(key: ResourceKey) -> list[Step]:
    """The steps a new resource gets right after its create."""
    calls: list[Step] = [Call(make(key)) for make in CREATION_CALLS.get(key.kind, ())]
    writes = [
        Write(key, s, (), "build", creation=True)
        for s in CREATION_WRITES.get(key.kind, ())
    ]
    return [*calls, *writes]


def _whole(comparison: ResourceComparison, desired: Resource | None) -> list[Step]:
    key, build = comparison.key, list[Step]()
    if comparison.action is Action.CREATE and desired is not None:
        build.append(Call(create_operation(key, desired)))
    if comparison.new:
        build += creation_steps(key)
    return build


def _writes(key: ResourceKey, apply: list[FieldChange], *, new: bool) -> list[Write]:
    named = {s for table in _SOURCES[key.kind] for s in table.values()}
    by_source: dict[Source, list[FieldChange]] = {}
    for change in apply:
        source = source_of(key.kind, binding_field(change.path))
        if source is not None and source not in _OPERATED:
            by_source.setdefault(source, []).append(change)
    writes: list[Write] = []
    for source in SOURCE_ORDER:
        changes = tuple(by_source.get(source, ()))
        if changes or (new and source in named):
            removes = (
                not new and bool(changes) and all(c.desired is ABSENT for c in changes)
            )
            writes.append(Write(key, source, changes, "remove" if removes else "build"))
    return writes


def _unheld(step: Step, held: Iterable[FieldPath]) -> bool:
    kind = step.resource.kind
    return isinstance(step, Call) or holding(kind, held, step.source) is None


def steps_for(
    comparison: ResourceComparison,
    desired: Resource | None,
    observed: Observation | None,
    covered: Collection[FieldPath] = (),
) -> ResourceSteps:
    """The steps that make the resource *desired*, with what is held or refused."""
    key = comparison.key
    if comparison.action is Action.REMOVE:
        return ResourceSteps((), (Call(delete_operation(key)),), (), ())
    building = {Action.CREATE, Action.UPDATE, Action.DRIFT}
    if comparison.action not in building and not comparison.new:
        return ResourceSteps((), (), (), ())
    holds = observed.held if observed else {}
    apply: list[FieldChange] = []
    held = [c for c in comparison.changes if c.outcome is FieldOutcome.HELD]
    for change in comparison.changes:
        if change.outcome is not FieldOutcome.APPLY or change.path in covered:
            continue
        source = source_of(key.kind, binding_field(change.path))
        if (path := holding(key.kind, holds, source)) is None:
            apply.append(change)
        else:
            why = f"held with {render_path(path)}: {holds[path]}"
            held.append(replace(change, outcome=FieldOutcome.HELD, reason=why))
    applied = {binding_field(c.path) for c in apply}
    fields = applied | {binding_field(c.path) for c in held}
    found = _operations(key, desired, observed, fields)
    refused = {
        f: [r for r in results if isinstance(r, Refused)]
        for f, results in found.items()
    }
    calls = [
        Call(result)
        for field, results in found.items()
        if field in applied
        for result in results
        if not isinstance(result, Refused)
    ]
    held = [c for c in held if not refused.get(binding_field(c.path))]
    writes = _writes(key, apply, new=comparison.new)
    build: list[Step] = [*_whole(comparison, desired)]
    build += [c for c in calls if c.phase == "build"]
    build += [w for w in writes if w.phase == "build"]
    remove: list[Step] = [w for w in writes if w.phase == "remove"]
    remove += [c for c in calls if c.phase == "remove"]
    return ResourceSteps(
        tuple(s for s in build if _unheld(s, holds)),
        tuple(s for s in remove if _unheld(s, holds)),
        tuple(held),
        tuple(r for rs in refused.values() for r in rs),
    )


_VERBS: Final[Mapping[type, str]] = {
    ops.CreateProfile: "create",
    ops.CreateAddressGroup: "create",
    ops.UpdateAddressGroup: "update",
    ops.SetDeviceSecretsOff: "turn device secrets off on",
    ops.EnableHub: "enable hub",
    ops.EnableBackhaul: "enable backhaul",
    ops.DisableBackhaul: "disable backhaul",
    ops.DisableHub: "disable hub",
    ops.DeleteEdge: "delete",
    ops.DeleteProfile: "delete",
    ops.DeleteAddressGroup: "delete",
}


def _call_text(op: Operation) -> str:
    target = op.resource.label
    match op:
        case ops.ProvisionEdge():
            licence = f"({op.model}, licence {op.licence})"
            return f"provision {target} on {op.profile.name} {licence}"
        case ops.AssignProfile():
            return f"assign {target} to {op.profile.name}"
        case (
            ops.EnableHub()
            | ops.EnableBackhaul()
            | ops.DisableBackhaul()
            | ops.DisableHub()
        ):
            return f"{_VERBS[type(op)]} {op.hub.name} on {target} ({op.segment})"
        case _:
            return f"{_VERBS[type(op)]} {target}"


def render_step(step: Step) -> str:
    """*step* as one line of text."""
    if isinstance(step, Call):
        return _call_text(step.operation)
    creation = " (creation settings)" if step.creation else ""
    return f"write {step.resource.label} {step.source}{creation}"
