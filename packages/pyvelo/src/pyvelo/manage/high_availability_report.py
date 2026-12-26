"""What a run says about each edge whose high availability it changes.

The VCO's state is quoted, never read as a pair that is formed.
"""

from collections.abc import Iterable, Iterator, Mapping
from typing import Final, NamedTuple

from pyvelo.client.enums.edge import HaState
from pyvelo.manage.bindings.helpers import is_enabled
from pyvelo.manage.bindings.high_availability_get import stored_high_availability
from pyvelo.manage.model import Edge, ResourceKey
from pyvelo.manage.model.high_availability import (
    HIGH_AVAILABILITY_FIELD,
    ActiveStandby,
    HighAvailability,
)
from pyvelo.manage.plan import Plan
from pyvelo.manage.profile_refusals import applied_changes
from pyvelo.manage.read import Seen
from pyvelo.manage.schedule import Schedule
from pyvelo.manage.snapshot import Snapshot
from pyvelo.manage.steps import Write


class HighAvailabilityNow(NamedTuple):
    """An edge's high availability in the VCO at one time."""

    paired: bool
    state: HaState | None
    """The state the VCO reports; None when it reports none."""


NOT_MADE: Final = HighAvailabilityNow(paired=False, state=None)
"""An edge that the run creates."""


class StoredHighAvailability(NamedTuple):
    """An edge's high availability as a run left it."""

    edge: ResourceKey
    stored: HighAvailability
    before: HighAvailabilityNow
    after: HighAvailabilityNow


def _now(snapshot: Snapshot, edge: ResourceKey) -> HighAvailabilityNow:
    wire = snapshot.edges.get(edge.name)
    if wire is None:
        return NOT_MADE
    state = wire.record.get("haState")
    return HighAvailabilityNow(
        is_enabled(stored_high_availability(wire)),
        HaState(state) if state in set(HaState) else None,
    )


def changed_high_availability(
    plan: Plan, schedule: Schedule, snapshot: Snapshot
) -> dict[ResourceKey, HighAvailabilityNow]:
    """Each edge whose high availability *schedule* writes, as the VCO has it now."""
    written = {
        step.resource
        for step in schedule.steps
        if isinstance(step, Write) and step.source == "deviceSettings"
    }
    return {
        key: _now(snapshot, key)
        for key, changes in applied_changes(plan).items()
        if key in written
        and any(change.path[0] == HIGH_AVAILABILITY_FIELD for change in changes)
    }


def stored_high_availability_of(
    before: Mapping[ResourceKey, HighAvailabilityNow],
    written: Iterable[ResourceKey],
    seen: Seen,
    snapshot: Snapshot,
) -> Iterator[StoredHighAvailability]:
    """What *seen* and *snapshot* hold for each edge of *before* that was *written*."""
    done = set(written)
    for key, was in before.items():
        value = seen[key].value if key in done and key in seen else None
        if isinstance(value, Edge) and value.high_availability is not None:
            yield StoredHighAvailability(
                key, value.high_availability, was, _now(snapshot, key)
            )


def _said(value: HighAvailability, before: HighAvailabilityNow) -> str:
    if isinstance(value, ActiveStandby):
        return f"{value.mode} on {value.interface}"
    left = ", which leaves one edge at the site" if before.paired else ""
    return f"{value.mode}{left}"


def stored_lines(stored: Iterable[StoredHighAvailability]) -> Iterator[str]:
    """A line per edge: what is stored and what the VCO reports."""
    for edge, value, before, after in stored:
        was = "" if before.state in {None, after.state} else f" ({before.state} before)"
        yield (
            f"{edge.label}: high availability is stored as {_said(value, before)};"
            f" the VCO reports {after.state or 'no state'}{was}"
        )


def planned_lines(
    edges: Mapping[str, Edge], changes: Mapping[ResourceKey, HighAvailabilityNow]
) -> Iterator[str]:
    """A line per edge of *changes*: what the next apply does, and the state now."""
    for key, now in changes.items():
        value = edges[key.name].high_availability if key.name in edges else None
        if value is not None:
            reported = "" if now.state is None else f"; the VCO reports {now.state}"
            yield (
                f"{key.label}: the next apply sets high availability to"
                f" {_said(value, now)}{reported}"
            )
