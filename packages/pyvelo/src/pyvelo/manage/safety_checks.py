"""The checks of each step and of the final state, with their messages."""

import functools
from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import get_args, get_origin

from pydantic import BaseModel

from pyvelo.core.fields import is_union
from pyvelo.manage import operations as ops
from pyvelo.manage.compare import Action, FieldOutcome
from pyvelo.manage.flatten import (
    FieldPath,
    is_model,
    item_type,
    marked,
    render_path,
    segment_order,
    unwrap,
)
from pyvelo.manage.markers import MarkerSite, map_keys
from pyvelo.manage.model import RESOURCES, ResourceKey
from pyvelo.manage.ownership import KeysOf, Kind, Ref
from pyvelo.manage.plan import Plan, resource_order
from pyvelo.manage.referrers import (
    Configuration,
    Foreign,
    Referrer,
    UnplacedListing,
)
from pyvelo.manage.safety_state import State
from pyvelo.manage.steps import (
    Call,
    Hold,
    binding_field,
    holding_field,
    render_step,
    source_of,
)


@dataclass(frozen=True)
class MissingResource:
    """A `Ref` at *path* of *referrer* names *target*, which does not exist."""

    referrer: ResourceKey
    path: FieldPath
    target: ResourceKey

    @property
    def message(self) -> str:
        """The problem as one line of text."""
        return (
            f"{self.referrer.label} {render_path(self.path)} refers to"
            f" {self.target.label}, which does not exist after this step"
        )


@dataclass(frozen=True)
class MissingKey:
    """A `KeysOf` at *path* of *referrer* names *name*, which *target*'s map lacks."""

    referrer: ResourceKey
    path: FieldPath
    name: str
    target: ResourceKey
    map_path: FieldPath

    @property
    def message(self) -> str:
        """The problem as one line of text."""
        return (
            f"{self.referrer.label} {render_path(self.path)} names {self.name},"
            f" which {self.target.label} {render_path(self.map_path)} lacks"
            " after this step"
        )


type Dangling = MissingResource | MissingKey


def unresolved(
    state: State, among: Iterable[ResourceKey] | None = None
) -> tuple[Dangling, ...]:
    """Each unresolved `Ref` and `KeysOf` of the existing resources (those *among*)."""
    keys = state.exists if among is None else state.exists.intersection(among)
    problems: dict[Dangling, None] = {}
    for key in sorted(keys, key=resource_order):
        for at in state.binding_fields(key):
            for site in state.sites(key, at):
                problems.update(dict.fromkeys(_site_problems(state, key, site)))
    return tuple(problems)


def _site_problems(
    state: State, key: ResourceKey, site: MarkerSite
) -> Iterator[Dangling]:
    if (target := site.referenced) is not None:
        if target not in state.exists:
            yield MissingResource(key, site.path, target)
    elif isinstance(site.marker, KeysOf):
        yield from _lacking(state, key, site.marker, site.value, site.path)


def _lacking(
    state: State, key: ResourceKey, marker: KeysOf, value: object, path: FieldPath
) -> Iterator[Dangling]:
    if not isinstance(value, dict):
        return
    dropped = state.dropped.get((key, binding_field(path)), frozenset())
    names = sorted(set(map_keys(value)) - dropped, key=segment_order)
    for target in state.via(key, marker):
        if target not in state.exists:
            continue
        available = state.map_keys(target, marker.path)
        if available is None:
            continue
        for name in names:
            if name not in available:
                yield MissingKey(key, path, name, target, marker.path)


def call_problems(state: State, step: Call, foreign: Foreign) -> list[str]:
    """What must hold before *step* and does not."""
    op = step.operation
    needed = [] if ops.is_create(op) else [op.resource]
    needed += [
        k
        for k in sorted(ops.needs(op), key=resource_order)
        # A removal may name an object the VCO has and the files leave out.
        if op.phase == "build" or k in state.observed
    ]
    problems = [
        f"{render_step(step)} needs {k.label}, which does not exist before this step"
        for k in needed
        if k not in state.exists
    ]
    if ops.is_delete(op):
        problems += _delete_problems(state, op.resource, foreign)
    return problems


def _delete_problems(
    state: State,
    target: ResourceKey,
    foreign: Foreign,
) -> Iterator[str]:
    for referrer in sorted(foreign, key=_referrer_order):
        if target in foreign[referrer]:
            yield (
                f"{target.label} is still used in the VCO by {referrer.label},"
                " which these files do not manage"
            )
    for referrer in sorted(state.exists - {target}, key=resource_order):
        for path in state.held.get(referrer, ()):
            if target.kind in _kinds_at(referrer.kind, path):
                what = render_path(path) if path else "the whole resource"
                yield (
                    f"cannot tell whether {referrer.label} uses {target.label}:"
                    f" {what} is held"
                )


def _referrer_order(referrer: Referrer) -> tuple[int, int, str]:
    match referrer:
        case Configuration():
            return 1, referrer.id, ""
        case UnplacedListing():
            return 2, 0, referrer.service
        case ResourceKey():
            return 0, *resource_order(referrer)


def _kinds_at(kind: Kind, path: FieldPath) -> frozenset[Kind]:
    annotation: object = RESOURCES[kind]
    metadata: tuple[object, ...] = ()
    for name in path:
        core, _ = unwrap(annotation)
        if is_model(core):
            info = core.model_fields[name]
            annotation, metadata = info.annotation, tuple(info.metadata)
        else:
            annotation, metadata = item_type(core), ()
    return _kinds(annotation, metadata)


def _kinds(annotation: object, metadata: tuple[object, ...]) -> frozenset[Kind]:
    core, marks = marked(annotation, metadata)
    found: frozenset[Kind] = frozenset(m.kind for m in marks if isinstance(m, Ref))
    if is_model(core):
        return found | _model_kinds(core)
    if is_union(core):
        return found.union(*(_kinds(a, ()) for a in get_args(core)))
    if get_origin(core) in {dict, tuple}:
        return found | _kinds(item_type(core), ())
    return found


@functools.cache
def _model_kinds(model: type[BaseModel]) -> frozenset[Kind]:
    return frozenset[Kind]().union(
        *(_kinds(i.annotation, tuple(i.metadata)) for i in model.model_fields.values())
    )


def _held(state: State, key: ResourceKey, at: FieldPath) -> bool:
    if state.field_state(key, at) == "held":
        return True
    return holding_field(key.kind, at, state.held.get(key, ())) is not None


def final_problems(
    state: State,
    plan: Plan,
    desired: Collection[ResourceKey],
    known: Collection[Dangling],
    kept: Mapping[ResourceKey, Collection[Hold]],
) -> list[str]:
    """What the final state lacks of the files, and its new dangling references.

    *kept* holds the changes that a run leaves out while another resource keeps a key.
    """
    problems = [
        f"{k.label} is in the files but does not exist"
        for k in sorted(desired, key=resource_order)
        if k not in state.exists
    ]
    for comparison in plan.resources:
        key = comparison.key
        if comparison.action is Action.REMOVE and key in state.exists:
            problems.append(f"{key.label} is to be deleted but still exists")
        if key not in desired or key not in state.exists:
            continue
        written = state.written.get(key, [])
        left_out = {hold.change.path for hold in kept.get(key, ())}
        unmet: dict[FieldPath, None] = {}
        for change in comparison.changes:
            at = binding_field(change.path)
            if (
                change.outcome is not FieldOutcome.APPLY
                or source_of(key.kind, at) is None
                or _held(state, key, at)
                or state.field_state(key, at) == "desired"
                or change in written
                or change.path in left_out
                or state.covered(key, change)
            ):
                continue
            unmet[at] = None
        problems += (
            f"{key.label} {render_path(at)} is not as the files state it"
            for at in unmet
        )
    problems += (p.message for p in unresolved(state) if p not in known)
    return problems
