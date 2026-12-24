"""The run's context: what each step reads of the plan and the run so far.

context = what a run carries from step to step; recorded = a resource with a
previous state; new = to create, or created and unfinished;
building = a new resource's reading, kept until its last build step;
decisions = the completion table's decision for each profile module the fill covers;
renaming = a rename the run sends, whose store re-key waits on its verified call.
"""

from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import NamedTuple

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.manage.bindings.base import Source
from pyvelo.manage.bindings.desired import CommentStamp
from pyvelo.manage.compare import ResourceComparison
from pyvelo.manage.completion import Decision
from pyvelo.manage.compliance import Filling, filling_of
from pyvelo.manage.flatten import FieldPath, Flat
from pyvelo.manage.life import UNDER_CONSTRUCTION, Life
from pyvelo.manage.lifecycle import planned_life
from pyvelo.manage.model import ResourceKey, Wanted
from pyvelo.manage.operations import Operation
from pyvelo.manage.plan import Plan
from pyvelo.manage.read import Holds
from pyvelo.manage.snapshot import Module, Snapshot
from pyvelo.manage.state import ModuleKey
from pyvelo.wire.fills import Fill


class PendingRename(NamedTuple):
    """A rename the run sends: the old key, and the recorded resources naming it."""

    old: ResourceKey
    referrers: frozenset[ResourceKey]


@dataclass
class Context:
    """What a run carries from step to step."""

    client: VcoClientProtocol
    reread: Callable[[], Awaitable[Snapshot]]
    snapshot: Snapshot
    desired: Wanted
    """D with defaults, as the plan compared it."""
    plan: Plan
    previous: dict[ResourceKey, Flat]
    stored: Mapping[ResourceKey, Flat]
    """The last applied state as the run found it, before any step recorded."""
    version: Callable[[], str]
    holds: Holds
    """The paths the plan's reading held, by resource."""
    scheduled: frozenset[ResourceKey]
    """The resources the schedule has steps for."""
    changed: set[tuple[ResourceKey, Module]] = field(default_factory=set)
    decisions: Mapping[ModuleKey, Decision] = field(
        default_factory=dict[ModuleKey, Decision]
    )
    fill: Fill | None = None
    """The fill of the VCO's release, when one is known."""
    today: date = field(default_factory=lambda: datetime.now(UTC).date())
    """The UTC date a completion is recorded on."""
    written: set[ModuleKey] = field(default_factory=set[ModuleKey])
    """The filled modules whose writes verified this run."""
    renaming: dict[ResourceKey, PendingRename] = field(
        default_factory=dict[ResourceKey, PendingRename]
    )
    """The renames still to verify, by the new key."""
    released: Mapping[ResourceKey, frozenset[FieldPath]] = field(
        default_factory=dict[ResourceKey, frozenset[FieldPath]]
    )
    """The unread units a roll back writes whole, by resource."""
    comment_stamp: CommentStamp | None = None
    """The date and author of the comments the run adds; None when it adds none."""

    def filling(self, key: ResourceKey, source: Source) -> Filling | None:
        """The module and fill a write of *key*'s *source* carries; None for none."""
        return filling_of(self.decisions, self.fill, key, source)


def call_fields(op: Operation) -> frozenset[FieldPath]:
    """The binding fields *op*'s call writes; none for most calls."""
    return frozenset() if op.writes is None else frozenset({op.writes})


def comparison_of(context: Context, key: ResourceKey) -> ResourceComparison | None:
    """The plan's comparison of *key*, if it has one."""
    return next((c for c in context.plan.resources if c.key == key), None)


def life_of(
    context: Context, key: ResourceKey, comparison: ResourceComparison | None
) -> Life:
    """The life the plan gives *key*."""
    return planned_life(comparison, recorded=key in context.previous)


def new_resources(context: Context) -> set[ResourceKey]:
    """The scheduled resources under construction with no state yet."""
    return {
        c.key
        for c in context.plan.resources
        if c.key in context.scheduled
        and life_of(context, c.key, c) in UNDER_CONSTRUCTION
    }
