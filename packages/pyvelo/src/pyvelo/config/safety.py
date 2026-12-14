"""No step leaves a dangling reference, checked offline.

State: which resources exist and, per resource and binding field, the value the
field holds: observed, desired, both (applied while some of its leaves stayed held
or drifted: checked against both), empty (created and not yet written) or held
(unknown); and per resource the `KeysOf` keys a cascade dropped.
"""

from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final, Literal, cast, override

from pydantic import BaseModel

from pyvelo.config import bindings
from pyvelo.config import operations as ops
from pyvelo.config.compare import FieldChange, FieldOutcome, ResourceComparison
from pyvelo.config.flatten import FieldPath
from pyvelo.config.load import Documents
from pyvelo.config.markers import MarkerSite, keys_of_sites, marker_sites
from pyvelo.config.model import Resource, ResourceKey
from pyvelo.config.ownership import KeysOf, Ref
from pyvelo.config.plan import Plan
from pyvelo.config.read import Observation
from pyvelo.config.safety_checks import call_problems, dangling, final_problems
from pyvelo.config.steps import (
    Call,
    Step,
    Write,
    binding_field,
    render_step,
    source_of,
)
from pyvelo.core.json import ABSENT

type FieldState = Literal["observed", "desired", "both", "empty", "held"]

_RECORD: Final = tuple((f,) for f in sorted(bindings.RECORD_FIELDS))
_COUNTS: Final[Mapping[bool, frozenset[str]]] = {
    True: frozenset({"both", "desired"}),
    False: frozenset({"both", "observed"}),
}


@dataclass
class ScheduleRefused(Exception):  # noqa: N818 (a refusal, not a failure)
    """Steps that cannot all run safely, with the step that fails and why."""

    step: int | Literal["refused", "end"]
    problems: tuple[str, ...]
    rendered: str = ""

    def __post_init__(self) -> None:
        """Keep the fields as the exception's arguments, so it pickles."""
        super().__init__(self.step, self.problems, self.rendered)

    @override
    def __str__(self) -> str:
        """One line per problem, prefixed with where it was found."""
        text = f" ({self.rendered})" if self.rendered else ""
        where = {"refused": "refused", "end": "after the last step"}.get(
            str(self.step), f"step {self.step}{text}"
        )
        return "\n".join(f"{where}: {problem}" for problem in self.problems)


type _Sites = Mapping[FieldPath, tuple[MarkerSite, ...]]


def _grouped(value: BaseModel | None) -> _Sites:
    found: dict[FieldPath, list[MarkerSite]] = {}
    for site in marker_sites(value) if value is not None else ():
        found.setdefault(binding_field(site.path), []).append(site)
    return {f: tuple(sites) for f, sites in found.items()}


@dataclass
class State:
    """The abstract state after the steps so far."""

    desired: Mapping[ResourceKey, Resource]
    observed: Mapping[ResourceKey, Resource]
    held: dict[ResourceKey, tuple[FieldPath, ...]]
    exists: set[ResourceKey]
    base: dict[ResourceKey, FieldState]
    fields: dict[ResourceKey, dict[FieldPath, FieldState]] = field(init=False)
    dropped: dict[tuple[ResourceKey, FieldPath], frozenset[str]] = field(init=False)
    written: dict[ResourceKey, list[FieldChange]] = field(init=False)
    grouped: Mapping[tuple[ResourceKey, bool], _Sites] = field(init=False)
    referrers: Mapping[ResourceKey, frozenset[ResourceKey]] = field(init=False)

    def __post_init__(self) -> None:
        """Start with nothing applied; index every D and O value's marker sites."""
        self.fields, self.dropped, self.written = {}, {}, {}
        values = ((True, self.desired), (False, self.observed))
        self.grouped = {(k, d): _grouped(v) for d, vs in values for k, v in vs.items()}
        self.referrers = _referrers(self.grouped.items())

    def touched(self, key: ResourceKey) -> set[ResourceKey]:
        """*key* and every resource whose D or O value refers to it."""
        return {key, *self.referrers.get(key, ())}

    def state(self, key: ResourceKey, at: FieldPath) -> FieldState:
        """The state of binding field *at* of *key*."""
        if at in self.fields.get(key, {}):
            return self.fields[key][at]
        held = self.held.get(key, ())
        if any(at[: len(p)] == p or p[: len(at)] == at for p in held):
            return "held"
        return self.base.get(key, "empty")

    def _sites(self, key: ResourceKey, *, desired: bool) -> _Sites:
        return self.grouped.get((key, desired), {})

    def sites(self, key: ResourceKey, at: FieldPath) -> Iterator[MarkerSite]:
        """The marker sites of binding field *at* of *key* as the state holds it."""
        state = self.state(key, at)
        for desired, counted in _COUNTS.items():
            if state in counted:
                yield from self._sites(key, desired=desired).get(at, ())

    def binding_fields(self, key: ResourceKey) -> list[FieldPath]:
        """Every binding field of *key* with a marker site in D or O."""
        return sorted({f for d in _COUNTS for f in self._sites(key, desired=d)})

    def map_keys(self, key: ResourceKey, path: FieldPath) -> frozenset[str] | None:
        """The keys of the map at *path* of *key*; None when held."""
        state = self.state(key, binding_field(path))
        if state == "held":
            return None
        found = [
            _keys((self.desired if d else self.observed).get(key), path)
            for d, counted in _COUNTS.items()
            if state in counted
        ] or [frozenset[str]()]
        return frozenset.intersection(*found)

    def via(self, key: ResourceKey, marker: KeysOf) -> Iterator[ResourceKey]:
        """The resources the `Ref` field *marker.via* of *key* names."""
        for site in self.sites(key, (marker.via,)):
            if isinstance(site.marker, Ref) and isinstance(site.value, str):
                yield ResourceKey(site.marker.kind, site.value)

    def create(self, key: ResourceKey, base: FieldState) -> None:
        """*key* exists with every field in state *base*."""
        self.remove(key)
        self.exists.add(key)
        self.base[key] = base

    def remove(self, key: ResourceKey) -> None:
        """Remove *key* and its state."""
        self.exists.discard(key)
        self.fields.pop(key, None)
        self.held.pop(key, None)
        self.written.pop(key, None)
        self.dropped = {d: k for d, k in self.dropped.items() if d[0] != key}

    def set(self, key: ResourceKey, at: FieldPath, state: FieldState) -> None:
        """Binding field *at* of *key* holds *state*."""
        self.fields.setdefault(key, {})[at] = state
        if state == "desired":
            _ = self.dropped.pop((key, at), None)

    def covered(self, key: ResourceKey, change: FieldChange) -> bool:
        """Whether a cascade already removed what *change* removes."""
        at = binding_field(change.path)
        dropped = self.dropped.get((key, at), frozenset())
        return change.path[len(at) : len(at) + 1] in {(k,) for k in dropped}


def _referrers(
    grouped: Iterable[tuple[tuple[ResourceKey, bool], _Sites]],
) -> dict[ResourceKey, frozenset[ResourceKey]]:
    found: dict[ResourceKey, set[ResourceKey]] = {}
    for (key, _), sites in grouped:
        for site in (s for group in sites.values() for s in group):
            if isinstance(site.marker, Ref) and isinstance(site.value, str):
                target = ResourceKey(site.marker.kind, site.value)
                found.setdefault(target, set()).add(key)
    return {target: frozenset(keys) for target, keys in found.items()}


def _keys(value: object, path: FieldPath) -> frozenset[str]:
    for name in path:
        value = cast("object", getattr(value, name, None))
    if not isinstance(value, dict):
        return frozenset()
    return frozenset(str(k) for k in cast("dict[object, object]", value))


def _apply_call(state: State, op: ops.Operation) -> None:
    key = op.resource
    match op:
        case ops.CreateProfile() | ops.ProvisionEdge() | ops.CreateAddressGroup():
            group = isinstance(op, ops.CreateAddressGroup)
            state.create(key, "desired" if group else "empty")
            for at in _RECORD if isinstance(op, ops.ProvisionEdge) else ():
                state.set(key, at, "desired")
        case ops.AssignProfile():
            state.set(key, ("profile",), "desired")
        case ops.UpdateAddressGroup():
            state.set(key, ("prefixes",), "desired")
        case ops.DeleteEdge() | ops.DeleteProfile() | ops.DeleteAddressGroup():
            state.remove(key)
        case _:
            pass


def removed_keys(step: Write, path: FieldPath) -> frozenset[str]:
    """The entries of the map at *path* that *step* removes whole."""
    gone: dict[str, bool] = {}
    for change in step.changes:
        if change.path[: len(path)] == path and change.path[len(path) :]:
            entry = change.path[len(path)]
            gone[entry] = gone.get(entry, True) and change.desired is ABSENT
    return frozenset(entry for entry, removed in gone.items() if removed)


def _apply_write(
    state: State, plan: Mapping[ResourceKey, ResourceComparison], step: Write
) -> None:
    key = step.resource
    cascades = [
        (kind, at, marker, removed)
        for kind, at, marker, target in keys_of_sites()
        if marker.cascade
        and target == key.kind
        and (removed := removed_keys(step, marker.path))
    ]
    comparison = plan.get(key)
    by_field: dict[FieldPath, list[FieldChange]] = {}
    for change in comparison.changes if comparison else ():
        at = binding_field(change.path)
        if source_of(key.kind, at) == step.source:
            by_field.setdefault(at, []).append(change)
    state.written.setdefault(key, []).extend(step.changes)
    for at, changes in by_field.items():
        if not any(c in step.changes for c in changes):
            continue
        rest = [
            c
            for c in changes
            if c not in step.changes
            and c.outcome is not FieldOutcome.CONVERGED
            and not state.covered(key, c)
        ]
        state.set(key, at, "both" if rest else "desired")
    for kind, site, marker, removed in cascades:
        at = binding_field(site)
        for referrer in state.referrers.get(key, ()):
            if referrer.kind == kind and key in state.via(referrer, marker):
                dropped = state.dropped.get((referrer, at), frozenset())
                state.dropped[referrer, at] = dropped | removed


def check_steps(
    steps: Sequence[Step],
    plan: Plan,
    desired: Documents,
    observed: Mapping[ResourceKey, Observation],
    foreign: Mapping[ResourceKey, frozenset[ResourceKey]],
) -> tuple[str, ...]:
    """The dangling references *observed* already has; raises at a failing step."""
    comparisons = {c.key: c for c in plan.resources}
    wanted = dict(desired.resources())
    state = State(
        wanted,
        {key: o.value for key, o in observed.items()},
        {key: tuple(o.held) for key, o in observed.items()},
        set(observed),
        dict.fromkeys(observed, cast("FieldState", "observed")),
    )
    initial = dangling(state)
    known = set(initial)
    for number, step in enumerate(steps, 1):
        if isinstance(step, Call):
            if before := call_problems(state, step, foreign):
                raise ScheduleRefused(number, tuple(before), render_step(step))
            _apply_call(state, step.operation)
        else:
            _apply_write(state, comparisons, step)
        touched = state.touched(step.resource)
        if after := [p for p in dangling(state, touched) if p not in known]:
            raise ScheduleRefused(number, tuple(after), render_step(step))
    if end := final_problems(state, plan, wanted, initial):
        raise ScheduleRefused("end", tuple(end))
    return tuple(initial)
