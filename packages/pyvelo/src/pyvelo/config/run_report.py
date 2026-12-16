"""What one apply did, and the report printed at its end.

held drift = a field the VCO changed outside the run, left as the VCO has it;
unverified = a resource whose first reading came from the VCO, not a verified step.
"""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Final

from pyvelo.config.compare import FieldChange, FieldOutcome
from pyvelo.config.execute import Executed
from pyvelo.config.flatten import render_path, render_value
from pyvelo.config.guard import Guarded
from pyvelo.config.identity import NAME
from pyvelo.config.model import ResourceKey
from pyvelo.config.pending import Claims
from pyvelo.config.plan import Plan, resource_order
from pyvelo.config.schedule import Schedule
from pyvelo.config.schedule_io import render_schedule

_GUARDED: Final = (
    "changed outside the run since its last verified step: {}; not overwritten"
)
_WAITS: Final = "waits on {}, which changed outside the run"
_RENAMED: Final = "renamed outside the run to {!r}"
_DRIFT: Final = frozenset({FieldOutcome.DRIFT, FieldOutcome.CONFLICT})


def guard_reason(guard: Guarded) -> str:
    """Why *guard*'s resource is held wholly: its outside edits, or what it waits on."""
    if guard.needs is not None:
        return _WAITS.format(guard.needs.label)
    paths = [render_path(p) for p in guard.paths if p != NAME]
    if guard.renamed_to is None:
        return _GUARDED.format(", ".join(paths))
    renamed = f"{_RENAMED.format(guard.renamed_to)}; not overwritten"
    return renamed if not paths else f"{renamed}; {_GUARDED.format(', '.join(paths))}"


def _held_drift(plan: Plan | None) -> tuple[tuple[ResourceKey, FieldChange], ...]:
    """Each field the VCO changed outside the run that the plan leaves as it is."""
    resources = () if plan is None else plan.resources
    return tuple(
        (r.key, c) for r in resources for c in r.changes if c.outcome in _DRIFT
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
    stuck: tuple[ResourceKey, ...] = ()
    """Recorded resources whose wanted change is held unread, with no step planned."""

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


def _drift_line(key: ResourceKey, change: FieldChange) -> str:
    if change.path == NAME:
        return f"{key.label}: {_RENAMED.format(change.observed)}; held"
    return (
        f"{key.label} {render_path(change.path)}: changed outside the run; held: the"
        f" VCO has {render_value(change.observed)}, the files"
        f" {render_value(change.desired)}"
    )


def _stuck_line(key: ResourceKey, schedule: Schedule | None) -> str:
    held = () if schedule is None else schedule.held
    fields = sorted({render_path(h.field) for h in held if h.resource == key})
    return (
        f"{key.label}: stuck: the files change {', '.join(fields)}, which cannot be"
        " read, and no step is planned for it"
    )


def _claim_lines(made: Claims) -> Iterator[str]:
    for key in sorted(made.claimed, key=resource_order):
        yield f"claimed {key.label}: the VCO holds it as {made.claimed[key]}"
    for key in sorted(made.dropped, key=resource_order):
        yield f"dropped {key.label}: pending, and no object has its name"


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
    lines.extend(_drift_line(key, change) for key, change in _held_drift(report.plan))
    lines.extend(_stuck_line(key, report.schedule) for key in report.stuck)
    lines.extend(
        f"{key.label}: first reading taken unverified" for key in report.unverified
    )
    lines.extend(_claim_lines(report.claims))
    return text + "".join(f"{line}\n" for line in lines)
