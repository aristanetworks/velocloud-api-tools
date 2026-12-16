"""A resource's comparison as steps.

Step: one operation (a Call) or one module write (a Write), in the build or the
remove phase. A binding field is the field one binding reads (`segments.<name>.<field>`
under segments); its source is the module or record it lives in. A creation write
carries the source's creation defaults and no user changes.
Hold: a change not written because the read holds a field; the change is under that
field (unreadable), shares its module (same module), or is the rewrite a changed
resource needs in a referrer whose module it holds (not rewritten).
"""

from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Final, Literal

from pyvelo.config import operations as ops
from pyvelo.config.bindings import BY_KIND
from pyvelo.config.bindings.base import OPERATED, Source
from pyvelo.config.bindings.field_ops import FieldOperations, checked_operations
from pyvelo.config.bindings.resources_ops import (
    CREATION_CALLS,
    CREATION_WRITES,
    assign_operations,
    create_operation,
    delete_operation,
    licence_operations,
    prefix_operations,
)
from pyvelo.config.bindings.vpn_ops import vpn_operations
from pyvelo.config.compare import Action, FieldChange, FieldOutcome, ResourceComparison
from pyvelo.config.flatten import FieldPath, starts_with
from pyvelo.config.life import NOT_YET_RECORDED
from pyvelo.config.location import Location
from pyvelo.config.model import Resource, ResourceKey, segments_of
from pyvelo.config.operations import Operation, Outcomes, Refused, phase_of
from pyvelo.config.operations.record import Phase
from pyvelo.config.ownership import Kind
from pyvelo.config.read import Observation
from pyvelo.config.snapshot import Module
from pyvelo.core.json import ABSENT
from pyvelo.wire.fills import Block

SOURCE_ORDER: Final[tuple[Module, ...]] = ("deviceSettings", "QOS", "firewall")
_RESOURCE_SOURCES: Final[Mapping[Kind, Mapping[str, Source]]] = {
    kind: {b.field: b.source for b in r.resource} for kind, r in BY_KIND.items()
}
_SEGMENT_SOURCES: Final[Mapping[Kind, Mapping[str, Source]]] = {
    kind: {b.field: b.source for b in r.segment} for kind, r in BY_KIND.items()
}
FIELD_OPERATIONS: Final = checked_operations(
    {
        ("Edge", "profile"): assign_operations,
        ("Edge", "licence"): licence_operations,
        ("AddressGroup", "prefixes"): prefix_operations,
        ("Profile", "vpn"): vpn_operations,
    }
)
_UNBOUND: Final = frozenset({"kind", "name", "version"})
_BUILDING: Final = frozenset({Action.CREATE, Action.UPDATE, Action.DRIFT})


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


type Completes = tuple[Block, ...] | Literal["unread"]


@dataclass(frozen=True)
class Write:
    """One write of a resource's module with these changes."""

    resource: ResourceKey
    source: Source
    changes: tuple[FieldChange, ...]
    phase: Phase
    creation: bool = False
    completes: Completes = ()
    """The blocks of a UI save the write adds; `unread` for a module not yet read."""


type Step = Call | Write


class HoldCause(StrEnum):
    """Why a held field holds a change."""

    UNREADABLE = "unreadable"
    SAME_MODULE = "same module"
    NOT_REWRITTEN = "not rewritten"


@dataclass(frozen=True)
class Hold:
    """A change not written, the held field behind it, and what a rewrite follows."""

    resource: ResourceKey
    change: FieldChange
    cause: HoldCause
    field: FieldPath
    after: ResourceKey | None = None


@dataclass(frozen=True)
class ResourceSteps:
    """One resource's steps per phase, and the changes held or refused."""

    build: tuple[Step, ...] = ()
    remove: tuple[Step, ...] = ()
    held: tuple[Hold, ...] = ()
    refused: tuple[Refused, ...] = ()


def binding_field(path: FieldPath) -> FieldPath:
    """The field of the binding that reads *path*."""
    return path[:3] if path[:1] == ("segments",) else path[:1]


def source_of(kind: Kind, field: FieldPath) -> Source | None:
    """The source of the binding field *field*; None for identity and whole segments."""
    if not field or field[0] in _UNBOUND or (at := Location.of(field)) is None:
        return None
    sources = _RESOURCE_SOURCES if at.segment is None else _SEGMENT_SOURCES
    return sources[kind][at.name]


def _value(resource: Resource | None, at: Location) -> object:
    if resource is None:
        return None
    if at.segment is not None:
        return getattr(segments_of(resource).get(at.segment), at.name, None)
    return getattr(resource, at.name, None)


def holding(
    kind: Kind, held: Iterable[FieldPath], source: Source | None
) -> FieldPath | None:
    """The first of *held* that holds *source*.

    A held path with no source (the whole value, whole segments, an identity field)
    holds every source.
    """
    return next(
        (p for p in held if source_of(kind, binding_field(p)) in {None, source}), None
    )


def _field_operations(kind: Kind, at: Location) -> FieldOperations | None:
    entry = FIELD_OPERATIONS.get((kind, at.name))
    on_segment = at.segment is not None
    return entry if entry is not None and entry.on_segment == on_segment else None


def _operations(
    key: ResourceKey,
    desired: Resource | None,
    observed: Observation | None,
    fields: Collection[FieldPath],
) -> dict[FieldPath, Outcomes]:
    seen = observed.value if observed is not None else None
    shown = observed.shown if observed is not None else frozenset()
    found: dict[FieldPath, Outcomes] = {}
    for field in sorted(fields):
        at = Location.of(field)
        if at is not None and (entry := _field_operations(key.kind, at)) is not None:
            before, after = _value(seen, at), _value(desired, at)
            found[field] = [
                r
                for r in entry(key, at.segment, before, after)
                if isinstance(r, Refused) or not r.done(shown)
            ]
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
    if comparison.life in NOT_YET_RECORDED:
        build += creation_steps(key)
    return build


def _writes(key: ResourceKey, apply: list[FieldChange], *, new: bool) -> list[Write]:
    named = {
        *_RESOURCE_SOURCES[key.kind].values(),
        *_SEGMENT_SOURCES[key.kind].values(),
    }
    by_source: dict[Source, list[FieldChange]] = {}
    for change in apply:
        source = source_of(key.kind, binding_field(change.path))
        if source is not None and source not in OPERATED:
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


def _held_field(path: FieldPath, holds: Iterable[FieldPath]) -> FieldPath:
    return next((p for p in holds if starts_with(path, p)), path)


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
        return ResourceSteps(remove=(Call(delete_operation(key)),))
    new = comparison.life in NOT_YET_RECORDED
    if comparison.action not in _BUILDING and not new:
        return ResourceSteps()
    holds = observed.held if observed else {}
    apply: list[FieldChange] = []
    held = [
        Hold(key, c, HoldCause.UNREADABLE, _held_field(c.path, holds))
        for c in comparison.changes
        if c.outcome is FieldOutcome.HELD
    ]
    for change in comparison.changes:
        if change.outcome is not FieldOutcome.APPLY or change.path in covered:
            continue
        source = source_of(key.kind, binding_field(change.path))
        if (path := holding(key.kind, holds, source)) is None:
            apply.append(change)
        else:
            kept = replace(change, outcome=FieldOutcome.HELD, reason=holds[path])
            held.append(Hold(key, kept, HoldCause.SAME_MODULE, path))
    applied = {binding_field(c.path) for c in apply}
    fields = applied | {binding_field(h.change.path) for h in held}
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
    held = [h for h in held if not refused.get(binding_field(h.change.path))]
    writes = _writes(key, apply, new=new)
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


def render_step(step: Step) -> str:
    """*step* as one line of text."""
    if isinstance(step, Call):
        return ops.describe(step.operation)
    creation = " (creation settings)" if step.creation else ""
    return f"write {step.resource.label} {step.source}{creation}{_completes(step)}"


def _completes(step: Write) -> str:
    match step.completes:
        case "unread":
            return " (completes: adds the blocks a UI save adds)"
        case ():
            return ""
        case blocks:
            return f" (completes: added {', '.join('.'.join(b) for b in blocks)})"
