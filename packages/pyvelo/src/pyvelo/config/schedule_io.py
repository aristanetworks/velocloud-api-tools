"""A plan from observations, and a schedule as text."""

from collections.abc import Collection, Iterator, Mapping

from pyvelo.config.flatten import Flat, render_path
from pyvelo.config.load import Documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.plan import Plan, plan
from pyvelo.config.read import Observation, observed_flat
from pyvelo.config.schedule import Schedule
from pyvelo.config.steps import render_step


def plan_from(
    desired: Documents,
    previous: Mapping[ResourceKey, Flat],
    observations: Mapping[ResourceKey, Observation],
    engine_created: Collection[ResourceKey],
) -> Plan:
    """The plan for *desired* against what *observations* read and hold."""
    observed = {key: observed_flat(o) for key, o in observations.items()}
    held = {key: o.held for key, o in observations.items() if o.held}
    return plan(desired, previous, observed, engine_created, held)


def _lines(schedule: Schedule) -> Iterator[str]:
    for phase in ("build", "remove"):
        numbered = [
            (n, step) for n, step in enumerate(schedule.steps, 1) if step.phase == phase
        ]
        if numbered:
            yield phase
        for n, step in numbered:
            yield f"  {n}. {render_step(step)}"
    for key, change in schedule.held:
        yield f"? {key.kind} {key.name} {render_path(change.path)}: {change.reason}"
    for problem in schedule.reported:
        yield f"reported: {problem}"


def render_schedule(schedule: Schedule) -> str:
    """*schedule* as text: numbered steps per phase, then what is held and reported."""
    return "".join(f"{line}\n" for line in _lines(schedule))
