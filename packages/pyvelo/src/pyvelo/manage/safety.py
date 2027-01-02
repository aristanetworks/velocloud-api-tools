"""No step leaves a dangling reference, checked offline."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal, NamedTuple, override

from pyvelo.core.json import ABSENT
from pyvelo.manage import bindings
from pyvelo.manage import operations as ops
from pyvelo.manage.compare import FieldChange, FieldOutcome, ResourceComparison
from pyvelo.manage.flatten import FieldPath, entry_of
from pyvelo.manage.load import Documents
from pyvelo.manage.markers import keys_of_sites
from pyvelo.manage.model import Resource, ResourceKey
from pyvelo.manage.plan import Plan
from pyvelo.manage.read import Seen
from pyvelo.manage.referrers import Foreign
from pyvelo.manage.safety_checks import call_problems, final_problems, unresolved
from pyvelo.manage.safety_state import FieldState, State
from pyvelo.manage.steps import (
    Call,
    Hold,
    KeptPorts,
    OneOfTwo,
    Step,
    Write,
    binding_field,
    render_step,
    source_of,
)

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


class ScheduleInputs(NamedTuple):
    """The plan, its comparisons and the defaulted files' resources, by resource.

    *kept* holds, by resource, the changes left out while another resource keeps a key.
    """

    plan: Plan
    comparisons: dict[ResourceKey, ResourceComparison]
    wanted: dict[ResourceKey, Resource]
    kept: Mapping[ResourceKey, Sequence[Hold]] = MappingProxyType({})


def schedule_inputs(plan: Plan, desired: Documents) -> ScheduleInputs:
    """*plan* and *desired* (the files with their defaults) keyed by resource."""
    comparisons = {c.key: c for c in plan.resources}
    return ScheduleInputs(plan, comparisons, dict(desired.resources()))


def _apply_call(state: State, op: ops.Operation) -> None:
    key = op.resource
    if ops.is_delete(op):
        state.remove(key)
        return
    if op.created is not None:
        state.create(key, "desired" if op.created == "whole" else "empty")
    if op.created == "record":
        for at in _RECORD:
            state.set(key, at, "desired")
    if op.writes is not None:
        state.set(key, op.writes, "desired")


def removed_keys(
    step: Write, path: FieldPath, planned: ResourceComparison | None
) -> frozenset[str]:
    """Entries at *path* *step* removes from, every *planned* leaf removed or gone.

    *planned* is None for a resource with nothing planned; its writes change nothing.
    """
    gone: dict[str, bool] = {}
    removing: set[str] = set()
    removed_paths = {c.path for c in step.changes if c.desired is ABSENT}
    for change in planned.changes if planned is not None else ():
        if (entry := entry_of(change.path, path)) is not None:
            written = change.path in removed_paths
            if written:
                removing.add(entry)
            absent = change.observed is ABSENT and change.desired is ABSENT
            gone[entry] = gone.get(entry, True) and (written or absent)
    return frozenset(entry for entry, removed in gone.items() if removed) & removing


def _apply_write(
    state: State, plan: Mapping[ResourceKey, ResourceComparison], step: Write
) -> None:
    match step.one_of_two:
        case OneOfTwo("keeps", KeptPorts()):
            # It names nothing that the edge does not already use.
            return
        case _:
            pass
    key = step.resource
    comparison = plan.get(key)
    cascades = [
        (site, removed)
        for site in keys_of_sites()
        if site.marker.cascade
        and site.target == key.kind
        and (removed := removed_keys(step, site.marker.path, comparison))
    ]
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
            c.path
            for c in changes
            if c not in state.written[key]
            and c.outcome not in {FieldOutcome.CONVERGED, FieldOutcome.RELEASED}
            and not state.covered(key, c)
        ]
        state.set(key, at, "both" if rest else "desired")
        state.waiting[key, at] = rest
    for site, removed in cascades:
        at = binding_field(site.path)
        referrers = state.referrers.get(key, ())
        for referrer in (r for r in referrers if r.kind == site.referrer):
            if key in state.via(referrer, site.marker):
                dropped = state.dropped.get((referrer, at), frozenset())
                state.dropped[referrer, at] = dropped | removed


def check_steps(
    steps: Sequence[Step], inputs: ScheduleInputs, observed: Seen, foreign: Foreign
) -> tuple[str, ...]:
    """The dangling references *observed* already has; raises at a failing step."""
    plan, comparisons, wanted = inputs.plan, inputs.comparisons, inputs.wanted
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
            messages = tuple(p.message for p in after)
            raise ScheduleRefused(number, messages, render_step(step))
    if end := final_problems(state, plan, wanted, known, inputs.kept):
        raise ScheduleRefused("end", tuple(end))
    return tuple(p.message for p in initial)
