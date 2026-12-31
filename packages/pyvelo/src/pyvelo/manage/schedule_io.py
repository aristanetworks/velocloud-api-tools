"""A plan from observations, and a schedule as text."""

from collections.abc import Collection, Iterator, Mapping

from pyvelo.manage.compliance import render_compliance
from pyvelo.manage.flatten import FieldPath, Flat, render_path
from pyvelo.manage.life import Life
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.vlan import vlan_label
from pyvelo.manage.plan import Plan, plan
from pyvelo.manage.read import Seen, holds_of, observed_flats
from pyvelo.manage.schedule import Schedule
from pyvelo.manage.steps import Hold, HoldCause, KeptWith, WaitedVlan, render_step


def plan_from(
    desired: Documents,
    previous: Mapping[ResourceKey, Flat],
    observations: Seen,
    unfinished: Collection[ResourceKey],
    lives: Mapping[ResourceKey, Life],
) -> Plan:
    """The plan for *desired* against what *observations* read and hold."""
    observed = observed_flats(observations)
    held = holds_of(observations)
    return plan(desired, previous, observed, unfinished, held, lives=lives)


def _why(hold: Hold) -> str:
    field, reason = render_path(hold.field), hold.change.reason
    match hold.cause, hold.after or hold.kept_with:
        case HoldCause.KEPT_WITH_OTHER, KeptWith(other, _, WaitedVlan() as vlan):
            return (
                f"waits while {other.label} keeps {vlan}, whose {vlan.change} is held"
                f" with {field}: {reason}"
            )
        case HoldCause.KEPT_WITH_OTHER, KeptWith(other, entry):
            return (
                f"kept while {other.label} keeps {vlan_label(int(entry[-1]))}, whose"
                f" removal is held with {field}: {reason}"
            )
        case HoldCause.NOT_REWRITTEN, ResourceKey() as after:
            return (
                f"not rewritten after {after.label} changed: {field} is held: {reason}"
            )
        case HoldCause.SAME_MODULE, _:
            return f"held with {field}: {reason}"
        case _:
            return f"{reason}"


def held_reasons(schedule: Schedule) -> dict[ResourceKey, dict[FieldPath, str]]:
    """Why each change that *schedule* holds is not made, by resource and path."""
    reasons: dict[ResourceKey, dict[FieldPath, str]] = {}
    for hold in schedule.held:
        reasons.setdefault(hold.resource, {})[hold.change.path] = _why(hold)
    return reasons


def _lines(schedule: Schedule, *, show_defaults: bool) -> Iterator[str]:
    for phase in ("build", "remove"):
        numbered = [
            (n, step) for n, step in enumerate(schedule.steps, 1) if step.phase == phase
        ]
        if numbered:
            yield phase
        for n, step in numbered:
            yield f"  {n}. {render_step(step, show_defaults=show_defaults)}"
    for hold in schedule.held:
        yield f"? {hold.resource.label} {render_path(hold.change.path)}: {_why(hold)}"
    for problem in schedule.reported:
        yield f"reported: {problem}"


def render_schedule(schedule: Schedule, *, show_defaults: bool = False) -> str:
    """*schedule* as text: steps per phase, what is held and reported, compliance."""
    steps = "".join(
        f"{line}\n" for line in _lines(schedule, show_defaults=show_defaults)
    )
    return steps + render_compliance(schedule.compliance, show_defaults=show_defaults)
