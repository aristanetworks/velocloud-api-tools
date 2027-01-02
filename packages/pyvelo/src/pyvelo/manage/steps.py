"""A resource's comparison as steps.

Step: one operation (a Call) or one module write (a Write), in the build or the
remove phase. A binding field is the field one binding reads (`segments.<name>.<field>`
under segments); its source is the module or record it lives in. A creation write
carries the source's creation defaults and no user changes.
Hold: a change not written because the read holds a field; the change is under that
field (unreadable), shares its module (same module), is the rewrite a changed
resource needs in a referrer whose module it holds (not rewritten), or removes or needs
a key that a held change keeps in the resource it refers to (kept with the other).
"""

from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Final, Literal, NamedTuple, Self, override

from pyvelo.core.json import ABSENT, Json
from pyvelo.manage import operations as ops
from pyvelo.manage.bindings import BY_KIND
from pyvelo.manage.bindings.base import Source, is_module
from pyvelo.manage.bindings.resources_ops import (
    CREATION_CALLS,
    CREATION_WRITES,
    create_operation,
    delete_operation,
)
from pyvelo.manage.bindings.unreadable_rules import UnreadableRule
from pyvelo.manage.compare import Action, FieldChange, FieldOutcome, ResourceComparison
from pyvelo.manage.flatten import FieldPath, Leaves, flatten, starts_with
from pyvelo.manage.life import NOT_YET_RECORDED
from pyvelo.manage.location import Location
from pyvelo.manage.model import Profile, Resource, ResourceKey
from pyvelo.manage.model.common import NAME
from pyvelo.manage.model.vlan import vlan_label
from pyvelo.manage.operations import Operation, Refused, phase_of
from pyvelo.manage.operations.record import Phase
from pyvelo.manage.operations.rename import RENAMES
from pyvelo.manage.ownership import Kind
from pyvelo.manage.read import Observation
from pyvelo.manage.snapshot import MODULE_NAMES, Module
from pyvelo.manage.steps_calls import field_outcomes, hub_lists
from pyvelo.wire.fills import Block, block_name

SOURCE_ORDER: Final[tuple[Module, ...]] = ("deviceSettings", "QOS", "firewall", "WAN")
_RESOURCE_SOURCES: Final[Mapping[Kind, Mapping[str, Source]]] = {
    kind: {b.field: b.source for b in r.resource} for kind, r in BY_KIND.items()
}
_SEGMENT_SOURCES: Final[Mapping[Kind, Mapping[str, Source]]] = {
    kind: {b.field: b.source for b in r.segment} for kind, r in BY_KIND.items()
}
_UNBOUND: Final = frozenset({"kind", "name", "version"})
_NO_STEPS: Final = frozenset({Action.FORGET, Action.MISSING, Action.REFUSE})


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


type Completes = tuple[Block, ...] | None
type Stage = Literal["keeps", "ends"]
"""Which of two writes of one module in a run it is, with another step between them.

The first keeps what that step needs, and the second ends it.
"""


@dataclass(frozen=True)
class HubSwap:
    """The old hubs that the two writes of a hub swap first keep and then remove."""

    hubs: tuple[str, ...]
    """The hubs that leave the profile."""
    backhaul: tuple[str, ...]
    """The hubs that stay listed and only lose backhaul."""

    def told(self, stage: Stage) -> str:
        """What the write of *stage* does to the hubs, as a plan shows it."""
        found = [*self.hubs]
        if self.backhaul:
            found.append(f"backhaul through {', '.join(self.backhaul)}")
        hubs = " and ".join(found)
        if stage == "keeps":
            return f"keeps {hubs} until the rules are saved"
        return f"removes {hubs}"


@dataclass(frozen=True)
class KeptPorts:
    """What an edge's first write takes over as it is, for its profile's write."""

    ports: tuple[str, ...]
    """The ports that stay as they are."""
    vlans: tuple[int, ...]
    """The VLANs taken over for them, by VLAN ID."""

    def told(self, stage: Stage) -> str:
        """What the write of *stage* does to the ports, as a plan shows it."""
        if stage == "ends":
            return ""
        *rest, last = (*self.ports, *(f"VLAN {vlan_id}" for vlan_id in self.vlans))
        listed = f"{', '.join(rest)} and {last}" if rest else last
        return f"keeps {listed} until the profile is written"


class OneOfTwo(NamedTuple):
    """One of two writes of a module in a run."""

    stage: Stage
    kept: HubSwap | KeptPorts
    """What the first write keeps; the same for both."""


@dataclass(frozen=True)
class Write:
    """One write of a resource's module with these changes."""

    resource: ResourceKey
    source: Module
    changes: tuple[FieldChange, ...]
    phase: Phase
    creation: bool = False
    completes: Completes = ()
    """The blocks of a UI save the write adds; None for a module not yet read.

    An edge write names only those it adds to rows it does not otherwise change.
    """
    resent: Leaves = field(default_factory=dict[FieldPath, Json])
    """First-reading leaves a rewrite sends again, as the run first read them."""
    one_of_two: OneOfTwo | None = None
    """Which of two writes it is, and what the first keeps; None for the only one."""
    removes: tuple[UnreadableRule, ...] = ()
    """The rules that cannot be read and the write takes out; it changes no other."""

    @property
    def stage(self) -> Stage | None:
        """Which of two writes it is; None for the only one."""
        return None if self.one_of_two is None else self.one_of_two.stage


type Step = Call | Write


class HoldCause(StrEnum):
    """Why a held field holds a change."""

    UNREADABLE = "unreadable"
    SAME_MODULE = "same module"
    NOT_REWRITTEN = "not rewritten"
    KEPT_WITH_OTHER = "kept with the other"


type _VlanChange = Literal["removal", "new name"]


class HeldVlan(NamedTuple):
    """A profile VLAN that the VCO still has as it was, as a change of it is held."""

    vlan_id: int
    name: str
    segment: str
    change: _VlanChange

    @classmethod
    def of(cls, profile: Profile, vlan_id: int, change: _VlanChange) -> Self:
        """VLAN *vlan_id* as *profile* was read, whose *change* is held."""
        was = profile.vlans[vlan_id]
        return cls(vlan_id, was.name, was.segment, change)

    @override
    def __str__(self) -> str:
        """The VLAN as text names it."""
        return vlan_label(self.vlan_id, self.name)


class KeptWith(NamedTuple):
    """The profile that keeps a VLAN, and what stays unwritten in an edge with it."""

    resource: ResourceKey
    entry: FieldPath
    """The edge's entry, by its path in the file."""
    vlan: HeldVlan
    waits: bool = False
    """Whether *entry* waits for *vlan*, and is not the edge's own entry for it."""


@dataclass(frozen=True)
class Hold:
    """A change not written, the held field behind it, and what a rewrite follows."""

    resource: ResourceKey
    change: FieldChange
    cause: HoldCause
    field: FieldPath
    after: ResourceKey | None = None
    kept_with: KeptWith | None = None
    """The resource whose *field* is held, when it is not the hold's own."""


@dataclass(frozen=True)
class ResourceSteps:
    """One resource's steps per phase, and the changes held or refused."""

    first: tuple[Step, ...] = ()
    """What goes before the steps of every other resource."""
    build: tuple[Step, ...] = ()
    remove: tuple[Step, ...] = ()
    held: tuple[Hold, ...] = ()
    refused: tuple[Refused, ...] = ()

    @property
    def settings_write(self) -> Write | None:
        """The write that changes the device settings, in any phase; of two the last."""
        return next(
            (
                step
                for step in (*self.first, *self.build, *self.remove)
                if isinstance(step, Write)
                and step.source == "deviceSettings"
                and (step.stage == "ends" or (step.changes and step.stage is None))
            ),
            None,
        )

    @property
    def keeping_write(self) -> Write | None:
        """The first of an edge's two writes, which goes before every other resource."""
        return next(
            (s for s in self.first if isinstance(s, Write) and s.stage == "keeps"),
            None,
        )


def binding_field(path: FieldPath) -> FieldPath:
    """The field of the binding that reads *path*."""
    return path[:3] if path[:1] == ("segments",) else path[:1]


def source_of(kind: Kind, field: FieldPath) -> Source | None:
    """The source of the binding field *field*; None for identity and whole segments."""
    if not field or field[0] in _UNBOUND or (at := Location.of(field)) is None:
        return None
    sources = _RESOURCE_SOURCES if at.segment is None else _SEGMENT_SOURCES
    return sources[kind][at.name]


def holding(
    kind: Kind, held: Iterable[FieldPath], source: Source | None
) -> FieldPath | None:
    """The first of *held* that holds *source*.

    A held path with no source (the whole value, whole segments, an identity field)
    holds every source. A held key of a keyed field holds none: its put leaves the key.
    """
    return next(
        (
            p
            for p in held
            if not is_held_key(p)
            and source_of(kind, binding_field(p)) in {None, source}
        ),
        None,
    )


def holding_field(
    kind: Kind, path: FieldPath, held: Iterable[FieldPath]
) -> FieldPath | None:
    """The held field that keeps a change at *path* from being written, if one does."""
    return holding(kind, held, source_of(kind, binding_field(path)))


class KeptChange(NamedTuple):
    """A change that a run keeps back, and the held field that makes it."""

    change: FieldChange
    field: FieldPath


def _split_changes(
    comparison: ResourceComparison, held: Collection[FieldPath]
) -> tuple[list[FieldChange], list[KeptChange]]:
    """What a run writes of *comparison*, and what it keeps back."""
    written: list[FieldChange] = []
    kept: list[KeptChange] = []
    for change in comparison.changes:
        if change.outcome is not FieldOutcome.APPLY:
            continue
        path = holding_field(comparison.key.kind, change.path, held)
        if path is None:
            written.append(change)
        else:
            kept.append(KeptChange(change, path))
    return written, kept


def written_changes(
    comparison: ResourceComparison, held: Collection[FieldPath]
) -> tuple[FieldChange, ...]:
    """The changes of *comparison* that a run writes: none whose module *held* holds."""
    return tuple(_split_changes(comparison, held)[0])


def kept_changes(
    comparison: ResourceComparison, held: Collection[FieldPath]
) -> tuple[KeptChange, ...]:
    """The changes of *comparison* that a run keeps back: *held* holds their module."""
    return tuple(_split_changes(comparison, held)[1])


def is_held_key(path: FieldPath) -> bool:
    """Whether the held *path* is one key of a keyed field, below its binding field."""
    return path != binding_field(path)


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


def _left_sources(kind: Kind, desired: Resource) -> frozenset[Source]:
    """The sources whose every binding field the file leaves out, keeping the VCO's."""
    flat = flatten(desired)
    segments = {p[1] for p in (*flat.leaves, *flat.left) if p[:1] == ("segments",)}
    paths: dict[Source, list[FieldPath]] = {}
    for name, source in _RESOURCE_SOURCES[kind].items():
        paths.setdefault(source, []).append((name,))
    for name, source in _SEGMENT_SOURCES[kind].items():
        found = paths.setdefault(source, [])
        found += [("segments", s, name) for s in segments]
    return frozenset(s for s, ps in paths.items() if ps and set(ps) <= flat.left)


def _writes(
    key: ResourceKey,
    apply: list[FieldChange],
    *,
    new: bool,
    left: Collection[Source],
) -> list[Write]:
    named = {
        *_RESOURCE_SOURCES[key.kind].values(),
        *_SEGMENT_SOURCES[key.kind].values(),
    } - set(left)
    by_source: dict[Module, list[FieldChange]] = {}
    for change in apply:
        source = source_of(key.kind, binding_field(change.path))
        if is_module(source):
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


def _renames(key: ResourceKey, apply: Iterable[FieldChange]) -> list[Step]:
    return [
        Call(RENAMES[key.kind](key, c.observed))
        for c in apply
        if c.path == NAME and isinstance(c.observed, str)
    ]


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
    kept_with_other: Collection[Hold] = (),
) -> ResourceSteps:
    """The steps that make the resource *desired*, with what is held or refused.

    Neither the *covered* changes nor those of *kept_with_other* are written.
    """
    key = comparison.key
    if comparison.action is Action.REMOVE:
        return ResourceSteps(remove=(Call(delete_operation(key)),))
    new = comparison.life in NOT_YET_RECORDED
    if comparison.action in _NO_STEPS and not new:
        return ResourceSteps()
    holds = observed.held if observed else {}
    written, kept = _split_changes(comparison, holds)
    unwritten = {*covered, *(h.change.path for h in kept_with_other)}
    apply = [c for c in written if c.path not in unwritten]
    held = [
        Hold(key, c, HoldCause.UNREADABLE, _held_field(c.path, holds))
        for c in comparison.changes
        if c.outcome is FieldOutcome.HELD
    ]
    for change, path in kept:
        if change.path not in covered:
            unsent = replace(change, outcome=FieldOutcome.HELD, reason=holds[path])
            held.append(Hold(key, unsent, HoldCause.SAME_MODULE, path))
    held += kept_with_other
    applied = {binding_field(c.path) for c in apply}
    rewritten = any(source_of(key.kind, f) == "deviceSettings" for f in applied)
    vpns = hub_lists(key, desired, observed, apply, rewritten=rewritten)
    fields = applied | vpns.keys() | {binding_field(h.change.path) for h in held}
    found = field_outcomes(key, desired, observed, fields, vpns)
    refused = {
        f: [r for r in results if isinstance(r, Refused)]
        for f, results in found.items()
    }
    calls = [
        Call(result)
        for field, results in found.items()
        if field in applied or field in vpns
        for result in results
        if not isinstance(result, Refused)
    ]
    held = [h for h in held if not refused.get(binding_field(h.change.path))]
    left = _left_sources(key.kind, desired) if new and desired else frozenset()
    writes = _writes(key, apply, new=new, left=left)
    build: list[Step] = _renames(key, apply)
    build += _whole(comparison, desired)
    build += [c for c in calls if c.phase == "build"]
    build += [w for w in writes if w.phase == "build"]
    remove: list[Step] = [w for w in writes if w.phase == "remove"]
    remove += [c for c in calls if c.phase == "remove"]
    return ResourceSteps(
        build=tuple(s for s in build if _unheld(s, holds)),
        remove=tuple(s for s in remove if _unheld(s, holds)),
        held=tuple(held),
        refused=tuple(r for rs in refused.values() for r in rs),
    )


def render_step(step: Step, *, show_defaults: bool = False) -> str:
    """*step* as one line; *show_defaults* names the defaults it adds, not a count."""
    if isinstance(step, Call):
        return ops.describe(step.operation)
    creation = " (creation settings)" if step.creation else ""
    stage = _stage_told(step)
    adds = _added(step, show_defaults=show_defaults)
    module = MODULE_NAMES[step.source]
    return f"write {step.resource.label} {module}{creation}{stage}{adds}"


def _stage_told(step: Write) -> str:
    if step.one_of_two is None:
        return ""
    stage, kept = step.one_of_two
    told = kept.told(stage)
    return f" ({told})" if told else ""


def count_of_defaults(count: int) -> str:
    """*count* defaults, as text."""
    return "1 default" if count == 1 else f"{count} defaults"


def _added(step: Write, *, show_defaults: bool) -> str:
    match step.completes:
        case ():
            return ""
        case None:
            added = "defaults"
        case blocks if show_defaults:
            added = ", ".join(map(block_name, blocks))
        case blocks:
            added = count_of_defaults(len(blocks))
    return f" (also adds {added}, as a save in the VCO does)"
