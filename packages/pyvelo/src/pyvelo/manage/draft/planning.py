"""What a draft would change, as a caller reads it before sending anything."""

from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from typing import Final, override

from pyvelo.core.json import ABSENT
from pyvelo.manage.changes import (
    Change,
    Wording,
    change_lines,
    changes_of,
    indented,
)
from pyvelo.manage.compare import OUTSIDE, Action, FieldChange, FieldOutcome, same_value
from pyvelo.manage.draft.fields import code_text, only_choices
from pyvelo.manage.draft.loading import label_of
from pyvelo.manage.flatten import FieldPath, Flat, is_model
from pyvelo.manage.life import Life
from pyvelo.manage.lifecycle import Refusal, Refusing
from pyvelo.manage.model import RESOURCES, ResourceKey
from pyvelo.manage.model_path import known_steps
from pyvelo.manage.plan import Plan
from pyvelo.manage.rule_comments import comments_added
from pyvelo.manage.schedule import Schedule
from pyvelo.manage.snapshot import MODULE_NAMES
from pyvelo.manage.steps import HoldCause, Write, count_of_defaults, render_step
from pyvelo.wire.fills import block_name

_REOPEN: Final = "in the VCO since the draft read it; open a new draft"
_LOST: Final[Mapping[Refusing, str]] = {
    Life.REPLACED: "replaced",
    Life.LOST: "deleted",
}


@dataclass(frozen=True)
class AddedDefaults:
    """The defaults one write also adds, as a save in the VCO's own pages does."""

    object: str
    """The profile or edge, such as profile Branch."""
    settings: str
    """The group of settings written, such as business policy."""
    names: tuple[str, ...]
    """The VCO's own name of each default."""

    @override
    def __str__(self) -> str:
        """One line that counts them."""
        return f"{self.object} {self.settings}: {count_of_defaults(len(self.names))}"


@dataclass(frozen=True)
class DraftPlan:
    """What a draft would change and send; print it to read it."""

    changes: tuple[Change, ...] = ()
    """Each setting that changes."""
    calls: tuple[str, ...] = ()
    """Each write, in the order sent."""
    filled: tuple[AddedDefaults, ...] = ()
    """The defaults each write also adds; the printed plan only counts them."""
    notes: tuple[str, ...] = ()
    """What the VCO also records that the changes do not show."""
    affected_edges: tuple[str, ...] = field(default=(), compare=False)
    """Each edge whose own business policy rules the VCO changes; for information."""
    refused: tuple[str, ...] = ()
    """Why nothing can be sent; empty when it can."""

    @override
    def __str__(self) -> str:
        """The refusals, or the changes by object, then the writes."""
        if self.refused:
            return "\n".join(["refused; nothing can be sent", *indented(self.refused)])
        if not self.changes and not self.calls:
            return "no changes"
        lines = [*change_lines(self.changes), "writes", *indented(self.calls)]
        if self.affected_edges:
            lines.append("the VCO also updates")
            lines += indented(
                f"edge {name}: its own business policy rules"
                for name in self.affected_edges
            )
        if self.notes:
            lines += ["note", *indented(self.notes)]
        if self.filled:
            lines += ["also adds defaults, as a save in the VCO does"]
            lines += indented(map(str, self.filled))
        return "\n".join(lines)


def _setting(key: ResourceKey, path: FieldPath) -> str:
    return code_text(RESOURCES[key.kind], path)


_IN_CODE: Final = Wording(
    _setting, "plan.changes has both orders", "plan.changes has both lists"
)


def _notes(plan: Plan, edited: Collection[ResourceKey]) -> Iterator[str]:
    """Whose name and which date the VCO saves with each comment that is new."""
    for key, change in comments_added(plan.resources):
        if key in edited:
            new = ", a new or renamed rule," if change.observed is ABSENT else ""
            yield (
                f"{label_of(key)}: the comments added to {_setting(key, change.path)}"
                f"{new} are saved with your name and today's date"
            )


def _offered(key: ResourceKey, change: FieldChange) -> bool:
    """Whether a draft offers the setting; one with a single choice it fills in."""
    steps = known_steps(RESOURCES[key.kind], change.path[:-1])
    core = steps[-1].core if steps else None
    return not (is_model(core) and change.path[-1] in only_choices(core))


def _of(
    plan: Plan, edited: Collection[ResourceKey]
) -> Iterator[tuple[ResourceKey, FieldChange]]:
    for found in plan.resources:
        if found.key in edited:
            changes = (c for c in found.changes if _offered(found.key, c))
            yield from ((found.key, change) for change in changes)


def lost_objects(refusals: Iterable[Refusal]) -> tuple[str, ...]:
    """Why no plan could be made: each object that is no longer the one read."""
    return tuple(f"{label_of(r.key)}: {_LOST[r.life]} {_REOPEN}" for r in refusals)


def outside_changes(plan: Plan, edited: Mapping[ResourceKey, Flat]) -> tuple[str, ...]:
    """Why *plan* cannot be sent: an object is gone, or an edited one has changed.

    *edited* is what the draft read of each, the settings it could not read included.
    """
    unread = [
        f"{label_of(key)}: {_setting(key, change.path)} cannot be changed: it can no"
        f" longer be read: {change.reason}"
        for key, change in _of(plan, edited)
        if change.outcome is FieldOutcome.HELD
        and not same_value(change.previous, change.desired)
        and not same_value(change.desired, edited[key].leaves.get(change.path, ABSENT))
    ]
    changed = [
        f"{label_of(key)}: {_setting(key, change.path)} changed {_REOPEN}"
        for key, change in _of(plan, edited)
        if change.outcome in OUTSIDE
    ]
    gone = [
        f"{label_of(found.key)}: deleted {_REOPEN}"
        for found in plan.resources
        if found.action is Action.MISSING
    ]
    refused = [
        f"{label_of(found.key)}: {found.reason or found.action}"
        for found in plan.resources
        if found.key in edited and found.action is Action.REFUSE
    ]
    return (*unread, *changed, *gone, *refused)


def _held(schedule: Schedule, edited: Collection[ResourceKey]) -> tuple[str, ...]:
    return tuple(
        f"{label_of(hold.resource)}: {_setting(hold.resource, hold.change.path)} cannot"
        f" be changed while {_setting(hold.resource, hold.field)}, which is saved"
        f" with it, cannot be read: {hold.change.reason}"
        for hold in schedule.held
        if hold.resource in edited and hold.cause is not HoldCause.UNREADABLE
    )


def draft_plan(
    plan: Plan, schedule: Schedule, edited: Mapping[ResourceKey, Flat]
) -> DraftPlan:
    """The plan a caller reads of an engine's *plan* and *schedule*."""
    others = [
        f"{label_of(step.resource)}: this edit would also change it, which a draft"
        " cannot do yet"
        for step in schedule.steps
        if step.resource not in edited
    ]
    refused = (*outside_changes(plan, edited), *_held(schedule, edited), *others)
    if refused:
        return DraftPlan(refused=refused)
    writes = [step for step in schedule.steps if isinstance(step, Write)]
    changes = tuple(
        change
        for found in plan.resources
        if found.key in edited
        for change in changes_of(
            found.key,
            label_of(found.key),
            tuple(c for c in found.changes if _offered(found.key, c)),
            _IN_CODE,
        )
    )
    return DraftPlan(
        changes,
        tuple(
            render_step(
                replace(step, completes=()) if isinstance(step, Write) else step
            )
            for step in schedule.steps
        ),
        tuple(
            AddedDefaults(
                label_of(write.resource),
                MODULE_NAMES[write.source],
                tuple(map(block_name, write.completes)),
            )
            for write in writes
            if write.completes
        ),
        tuple(_notes(plan, edited)),
    )
