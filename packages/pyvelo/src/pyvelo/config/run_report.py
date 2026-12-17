"""What one apply did, and the report printed at its end.

held drift = a field the VCO changed outside the run, left as the VCO has it;
unverified = a resource whose first reading came from the VCO, not a verified step.
"""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Final, NamedTuple

from pyvelo.config.compare import (
    RENAMED_OUTSIDE,
    FieldChange,
    FieldOutcome,
    same_value,
)
from pyvelo.config.execute import Executed
from pyvelo.config.execute_context import call_fields
from pyvelo.config.flatten import FieldPath, render_path, render_value
from pyvelo.config.guard import Guarded
from pyvelo.config.life import Life
from pyvelo.config.lifecycle import scheduled_life
from pyvelo.config.model import ResourceKey
from pyvelo.config.model.common import NAME
from pyvelo.config.operations import is_rename
from pyvelo.config.pending import Claims
from pyvelo.config.plan import Plan, refuses, resource_order
from pyvelo.config.renames import Renames
from pyvelo.config.schedule import Schedule
from pyvelo.config.schedule_io import render_schedule
from pyvelo.config.steps import Call, Step, binding_field

_GUARDED: Final = (
    "changed outside the run since its last verified step: {}; not overwritten"
)
_WAITS: Final = "waits on {}, which changed outside the run"


def guard_reason(guard: Guarded) -> str:
    """Why *guard*'s resource is held wholly: its outside edits, or what it waits on."""
    if guard.needs is not None:
        return _WAITS.format(guard.needs.label)
    paths = [render_path(p) for p in guard.paths if p != NAME]
    if guard.renamed_to is None:
        return _GUARDED.format(", ".join(paths))
    renamed = f"{RENAMED_OUTSIDE.format(guard.renamed_to)}; not overwritten"
    return renamed if not paths else f"{renamed}; {_GUARDED.format(', '.join(paths))}"


class HeldDrift(NamedTuple):
    """A field the VCO changed outside the run that the plan leaves as it is."""

    key: ResourceKey
    change: FieldChange


class Stuck(NamedTuple):
    """A recorded resource with a held field the files change that no step writes."""

    key: ResourceKey
    fields: tuple[FieldPath, ...]
    """The held fields the files change."""


def _step_fields(step: Step) -> frozenset[FieldPath]:
    if isinstance(step, Call):
        return call_fields(step.operation)
    return frozenset(binding_field(c.path) for c in step.changes)


def stuck_of(
    scheduled: Schedule, by_key: Mapping[ResourceKey, Life]
) -> tuple[Stuck, ...]:
    """The resources on record that a held field the files change leaves stuck."""
    stepped: dict[ResourceKey, set[FieldPath]] = {}
    for step in scheduled.steps:
        stepped.setdefault(step.resource, set()).update(_step_fields(step))
    held: dict[ResourceKey, dict[FieldPath, set[FieldPath]]] = {}
    for hold in scheduled.held:
        if not same_value(hold.change.previous, hold.change.desired):
            fields = held.setdefault(hold.resource, {})
            fields.setdefault(binding_field(hold.change.path), set()).add(hold.field)
    found: list[Stuck] = []
    for key in sorted(by_key, key=resource_order):
        fields, written = held.get(key, {}), stepped.get(key, set())
        if (
            scheduled_life(by_key[key], held=fields.keys(), stepped=written)
            is Life.STUCK
        ):
            paths = {p for f, ps in fields.items() if f not in written for p in ps}
            found.append(Stuck(key, tuple(sorted(paths, key=render_path))))
    return tuple(found)


def _held_drift(plan: Plan | None) -> tuple[HeldDrift, ...]:
    """Each drift held on a resource whose comparison does not refuse the run."""
    resources = () if plan is None else plan.resources
    return tuple(
        HeldDrift(r.key, c)
        for r in resources
        if not refuses(r)
        for c in r.changes
        if c.outcome is FieldOutcome.DRIFT
    )


@dataclass(frozen=True)
class RunReport:
    """What one apply planned, scheduled, refused, claimed and executed."""

    plan: Plan | None
    schedule: Schedule | None
    refused: str | None
    claims: Claims
    executed: Executed | None
    guarded: tuple[Guarded, ...] = ()
    unverified: tuple[ResourceKey, ...] = ()
    """Resources whose first reading came from the VCO, not from a verified step."""
    stuck: tuple[Stuck, ...] = ()
    """Recorded resources whose wanted change is held unread, with no step planned."""
    renames: Renames | None = None
    """The renames the files state, as resolved against the state."""

    @property
    def ok(self) -> bool:
        """Nothing refused, guarded, drifted or stuck, and every step done."""
        return (
            self.refused is None
            and not self.guarded
            and not self.stuck
            and not _held_drift(self.plan)
            and self.executed is not None
            and self.executed.stop is None
        )


def _drift_line(drift: HeldDrift) -> str:
    key, change = drift
    if change.path == NAME:
        return f"{key.label}: {RENAMED_OUTSIDE.format(change.observed)}; held"
    return (
        f"{key.label} {render_path(change.path)}: changed outside the run; held: the"
        f" VCO has {render_value(change.observed)}, the files"
        f" {render_value(change.desired)}"
    )


def _stuck_line(stuck: Stuck) -> str:
    fields = ", ".join(render_path(f) for f in stuck.fields)
    return (
        f"{stuck.key.label}: stuck: the files change {fields}, which cannot be"
        " read, and no step is planned for it"
    )


def _claim_lines(made: Claims) -> Iterator[str]:
    for key in sorted(made.claimed, key=resource_order):
        yield f"claimed {key.label}: the VCO holds it as {made.claimed[key]}"
    for key in sorted(made.dropped, key=resource_order):
        yield f"dropped {key.label}: pending, and no object has its name"


def _rename_lines(report: RunReport) -> Iterator[str]:
    renames, executed, scheduled = report.renames, report.executed, report.schedule
    if renames is None:
        return
    steps = () if executed is None or scheduled is None else scheduled.steps
    made = renames.shown | {
        s.resource
        for s in steps[: 0 if executed is None else executed.done]
        if isinstance(s, Call) and is_rename(s.operation)
    }
    for old in sorted(renames.moved, key=resource_order):
        if (new := renames.moved[old]) in made:
            yield f"renamed {old.label} to {new.name}"
    for new in sorted(renames.done, key=resource_order):
        yield f"renamed_from on {new.label} is applied and can be removed"


def render_report(report: RunReport) -> str:
    """The schedule, the refusal or stop, what is held or stuck, then the claims."""
    text = "" if report.schedule is None else render_schedule(report.schedule)
    lines: list[str] = []
    if report.refused is not None:
        lines.append(report.refused)
    stop = None if report.executed is None else report.executed.stop
    if stop is not None:
        lines.append(f"stopped at step {stop.step} ({stop.rendered}): {stop.reason}")
    lines.extend(f"{g.key.label}: {guard_reason(g)}" for g in report.guarded)
    lines.extend(_drift_line(drift) for drift in _held_drift(report.plan))
    lines.extend(_stuck_line(stuck) for stuck in report.stuck)
    lines.extend(
        f"{key.label}: first reading taken unverified" for key in report.unverified
    )
    lines.extend(_claim_lines(report.claims))
    lines.extend(_rename_lines(report))
    return text + "".join(f"{line}\n" for line in lines)
