"""The checks of each step and of the final state, with their messages."""

import functools
import types
from collections.abc import Collection, Iterator, Mapping
from typing import (
    Protocol,
    Union,  # pyright: ignore[reportDeprecated]  # get_origin of an aliased union is typing.Union
    cast,
    get_args,
    get_origin,
)

from pydantic import BaseModel

from pyvelo.config import operations as ops
from pyvelo.config.bindings.base import Source
from pyvelo.config.compare import Action, FieldChange, FieldOutcome
from pyvelo.config.flatten import FieldPath, item_type, marked, render_path, unwrap
from pyvelo.config.markers import MarkerSite
from pyvelo.config.model import RESOURCES, ResourceKey
from pyvelo.config.ownership import KeysOf, Kind, Ref
from pyvelo.config.plan import Plan, resource_order
from pyvelo.config.steps import Call, binding_field, render_step, source_of


class State(Protocol):
    """What the checks read of the abstract state."""

    @property
    def exists(self) -> set[ResourceKey]:
        """The resources that exist."""
        ...

    @property
    def held(self) -> Mapping[ResourceKey, tuple[FieldPath, ...]]:
        """The paths each resource's read held."""
        ...

    @property
    def dropped(self) -> Mapping[tuple[ResourceKey, FieldPath], frozenset[str]]:
        """The `KeysOf` keys a cascade dropped, by resource and binding field."""
        ...

    @property
    def written(self) -> Mapping[ResourceKey, list[FieldChange]]:
        """The changes written so far, by resource."""
        ...

    def state(self, key: ResourceKey, at: FieldPath) -> str:
        """The state of binding field *at* of *key*."""
        ...

    def sites(self, key: ResourceKey, at: FieldPath) -> Iterator[MarkerSite]:
        """The marker sites of binding field *at* of *key* as the state holds it."""
        ...

    def binding_fields(self, key: ResourceKey) -> list[FieldPath]:
        """Every binding field of *key* with a marker site in D or O."""
        ...

    def map_keys(
        self, key: ResourceKey, path: FieldPath, *, union: bool
    ) -> frozenset[str] | None:
        """The keys of the map at *path* of *key*; None when held."""
        ...

    def via(self, key: ResourceKey, marker: KeysOf) -> Iterator[ResourceKey]:
        """The resources the `Ref` field *marker.via* of *key* names."""
        ...

    def covered(self, key: ResourceKey, change: FieldChange) -> bool:
        """Whether a cascade already removed what *change* removes."""
        ...


def _named(key: ResourceKey) -> str:
    return f"{key.kind} {key.name}"


def dangling(state: State) -> list[str]:
    """Each `Ref` and `KeysOf` of an existing resource that does not resolve."""
    problems: list[str] = []
    for key in sorted(state.exists, key=resource_order):
        for at in state.binding_fields(key):
            if state.state(key, at) == "held":
                continue
            for site in state.sites(key, at):
                problems += [
                    p for p in _site_problems(state, key, site) if p not in problems
                ]
    return problems


def _site_problems(state: State, key: ResourceKey, site: MarkerSite) -> Iterator[str]:
    if isinstance(site.marker, Ref) and isinstance(site.value, str):
        target = ResourceKey(site.marker.kind, site.value)
        if target not in state.exists:
            yield (
                f"{_named(key)} refers to {_named(target)},"
                " which does not exist after this step"
            )
    elif isinstance(site.marker, KeysOf):
        yield from _lacking(state, key, site.marker, site.value, site.path)


def _lacking(
    state: State, key: ResourceKey, marker: KeysOf, value: object, path: FieldPath
) -> Iterator[str]:
    if not isinstance(value, dict):
        return
    dropped = state.dropped.get((key, binding_field(path)), frozenset())
    names = sorted({str(k) for k in cast("dict[object, object]", value)} - dropped)
    for target in state.via(key, marker):
        if target not in state.exists:
            continue
        available = state.map_keys(target, marker.path, union=False)
        if available is None:
            continue
        for name in names:
            if name not in available:
                yield (
                    f"{_named(key)} {render_path(path)} names {name}, which"
                    f" {_named(target)} {render_path(marker.path)} lacks"
                    " after this step"
                )


def call_problems(
    state: State, step: Call, foreign: Mapping[ResourceKey, frozenset[ResourceKey]]
) -> list[str]:
    """What must hold before *step* and does not."""
    op = step.operation
    creates = isinstance(
        op, ops.CreateProfile | ops.ProvisionEdge | ops.CreateAddressGroup
    )
    needed = [] if creates else [op.resource]
    needed += sorted(ops.needs(op), key=resource_order)
    problems = [
        f"{render_step(step)} needs {_named(k)}, which does not exist before this step"
        for k in needed
        if k not in state.exists
    ]
    if isinstance(op, ops.DeleteEdge | ops.DeleteProfile | ops.DeleteAddressGroup):
        problems += _delete_problems(state, op.resource, foreign)
    return problems


def _delete_problems(
    state: State,
    target: ResourceKey,
    foreign: Mapping[ResourceKey, frozenset[ResourceKey]],
) -> Iterator[str]:
    for referrer in sorted(foreign, key=resource_order):
        if target in foreign[referrer]:
            yield (
                f"{_named(target)} is still used in the VCO by {_named(referrer)},"
                " which these files do not manage"
            )
    for referrer in sorted(state.exists - {target}, key=resource_order):
        for path in state.held.get(referrer, ()):
            if target.kind in _kinds_at(referrer.kind, path):
                what = render_path(path) if path else "the whole resource"
                yield (
                    f"cannot tell whether {_named(referrer)} uses {_named(target)}:"
                    f" {what} is held"
                )


def _kinds_at(kind: Kind, path: FieldPath) -> frozenset[Kind]:
    annotation: object = RESOURCES[kind]
    metadata: tuple[object, ...] = ()
    for name in path:
        core, _ = unwrap(annotation)
        if isinstance(core, type) and issubclass(core, BaseModel):
            info = core.model_fields[name]
            annotation, metadata = info.annotation, tuple(info.metadata)
        else:
            annotation, metadata = item_type(core), ()
    return _kinds(annotation, metadata)


def _kinds(annotation: object, metadata: tuple[object, ...]) -> frozenset[Kind]:
    core, marks = marked(annotation, metadata)
    found: frozenset[Kind] = frozenset(m.kind for m in marks if isinstance(m, Ref))
    if isinstance(core, type) and issubclass(core, BaseModel):
        return found | _model_kinds(core)
    if get_origin(core) in {Union, types.UnionType}:  # pyright: ignore[reportDeprecated]
        return found.union(*(_kinds(a, ()) for a in get_args(core)))
    if get_origin(core) in {dict, tuple}:
        return found | _kinds(item_type(core), ())
    return found


@functools.cache
def _model_kinds(model: type[BaseModel]) -> frozenset[Kind]:
    return frozenset[Kind]().union(
        *(_kinds(i.annotation, tuple(i.metadata)) for i in model.model_fields.values())
    )


def field_source(kind: Kind, path: FieldPath) -> Source | None:
    """The source of the binding field that reads *path*; None for identity fields."""
    at = binding_field(path)
    if not path or (at[:1] == ("segments",) and not at[2:]):
        return None
    return source_of(kind, at)


def _held(state: State, key: ResourceKey, at: FieldPath) -> bool:
    if state.state(key, at) == "held":
        return True
    source = field_source(key.kind, at)
    return any(
        field_source(key.kind, p) in {None, source} for p in state.held.get(key, ())
    )


def final_problems(
    state: State, plan: Plan, desired: Collection[ResourceKey], initial: list[str]
) -> list[str]:
    """What the final state lacks of the files, and its new dangling references."""
    problems = [
        f"{_named(k)} is in the files but does not exist"
        for k in sorted(desired, key=resource_order)
        if k not in state.exists
    ]
    for comparison in plan.resources:
        key = comparison.key
        if comparison.action is Action.REMOVE and key in state.exists:
            problems.append(f"{_named(key)} is to be deleted but still exists")
        if key not in desired or key not in state.exists:
            continue
        written = state.written.get(key, [])
        for change in comparison.changes:
            at = binding_field(change.path)
            if (
                change.outcome is not FieldOutcome.APPLY
                or field_source(key.kind, at) is None
                or _held(state, key, at)
                or state.state(key, at) == "desired"
                or change in written
                or state.covered(key, change)
            ):
                continue
            problem = f"{_named(key)} {render_path(at)} is not as the files state it"
            if problem not in problems:
                problems.append(problem)
    return problems + [p for p in dangling(state) if p not in initial]
