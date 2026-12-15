"""No step leaves a dangling reference, checked offline."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Literal, override

from pyvelo.config import bindings
from pyvelo.config import operations as ops
from pyvelo.config.compare import FieldChange, FieldOutcome, ResourceComparison
from pyvelo.config.flatten import FieldPath
from pyvelo.config.load import Documents
from pyvelo.config.markers import keys_of_sites
from pyvelo.config.model import ResourceKey
from pyvelo.config.plan import Plan
from pyvelo.config.read import Observation
from pyvelo.config.safety_checks import call_problems, final_problems, unresolved
from pyvelo.config.safety_state import FieldState, State
from pyvelo.config.steps import (
    Call,
    Step,
    Write,
    binding_field,
    render_step,
    source_of,
)
from pyvelo.core.json import ABSENT

_RECORD: Final = tuple((f,) for f in sorted(bindings.RECORD_FIELDS))


@dataclass(unsafe_hash=True)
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
        match self.step:
            case "refused":
                where = "refused"
            case "end":
                where = "after the last step"
            case _:
                where = f"step {self.step}{text}"
        return "\n".join(f"{where}: {problem}" for problem in self.problems)


def _apply_call(state: State, op: ops.Operation) -> None:
    key = op.resource
    match op:
        case ops.CreateAddressGroup():
            state.create(key, "desired")
        case ops.ProvisionEdge():
            state.create(key, "empty")
            for at in _RECORD:
                state.set(key, at, "desired")
        case ops.CreateProfile():
            state.create(key, "empty")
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
        (site, removed)
        for site in keys_of_sites()
        if site.marker.cascade
        and site.target == key.kind
        and (removed := removed_keys(step, site.marker.path))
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
    for site, removed in cascades:
        at = binding_field(site.path)
        referrers = state.referrers.get(key, ())
        for referrer in (r for r in referrers if r.kind == site.referrer):
            if key in state.via(referrer, site.marker):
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
    base: dict[ResourceKey, FieldState] = dict.fromkeys(observed, "observed")
    state = State(
        wanted,
        {key: o.value for key, o in observed.items()},
        {key: tuple(o.held) for key, o in observed.items()},
        set(observed),
        base,
    )
    initial = unresolved(state)
    known = frozenset(initial)
    for number, step in enumerate(steps, 1):
        if isinstance(step, Call):
            if before := call_problems(state, step, foreign):
                raise ScheduleRefused(number, tuple(before), render_step(step))
            _apply_call(state, step.operation)
        else:
            _apply_write(state, comparisons, step)
        touched = state.touched(step.resource)
        if after := [p for p in unresolved(state, touched) if p not in known]:
            raise ScheduleRefused(number, tuple(after), render_step(step))
    if end := final_problems(state, plan, wanted, known):
        raise ScheduleRefused("end", tuple(end))
    return initial
