"""What a draft would change, as a caller reads it before sending anything."""

from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass, replace
from typing import Final, override

from pyvelo.core.json import ABSENT, Json, Value, is_dict, is_list
from pyvelo.manage.compare import OUTSIDE, Action, FieldChange, FieldOutcome
from pyvelo.manage.draft.loading import label_of
from pyvelo.manage.draft.nodes import setting_text
from pyvelo.manage.flatten import FieldPath, render_value
from pyvelo.manage.model import RESOURCES, ResourceKey
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.plan import Plan
from pyvelo.manage.schedule import Schedule
from pyvelo.manage.steps import HoldCause, Write, render_step

_GLOBAL: Final = f'segments["{GLOBAL_SEGMENT}"].'
_LIFTED: Final = "match"
"""The part of a rule whose settings a handle has on the rule itself."""


@dataclass(frozen=True)
class Change:
    """One setting a draft changes: where, and its value before and after."""

    object: str
    """The profile or edge, such as profile Branch."""
    setting: str
    """The setting, as it is written in code: bgp.local_as."""
    before: Value
    """The VCO's value; ABSENT when it has none."""
    after: Value
    """The draft's value; ABSENT when it removes it."""

    @override
    def __str__(self) -> str:
        """One line: + for added, - for removed, ~ for changed."""
        if self.before is ABSENT:
            return f"+ {self.setting}: {_shown(self.after)}"
        if self.after is ABSENT:
            return f"- {self.setting} (was {_shown(self.before)})"
        return f"~ {self.setting}: {_shown(self.before)} -> {_shown(self.after)}"


@dataclass(frozen=True)
class DraftPlan:
    """What a draft would change and send; print it to read it."""

    changes: tuple[Change, ...] = ()
    """Each setting that changes."""
    calls: tuple[str, ...] = ()
    """Each write, in the order sent."""
    filled: tuple[str, ...] = ()
    """The defaults the writes also add, as a save in the VCO's own pages does."""
    refused: tuple[str, ...] = ()
    """Why nothing can be sent; empty when it can."""

    @override
    def __str__(self) -> str:
        """The refusals, or the changes by object, then the writes."""
        if self.refused:
            return "\n".join(["refused; nothing can be sent", *_indented(self.refused)])
        if not self.changes:
            return "no changes"
        lines: list[str] = []
        for name in dict.fromkeys(change.object for change in self.changes):
            lines.append(name)
            lines += _indented(str(c) for c in self.changes if c.object == name)
        lines += ["writes", *_indented(self.calls)]
        if self.filled:
            lines += ["also adds these defaults, as a save in the VCO does"]
            lines += _indented(self.filled)
        return "\n".join(lines)


def _indented(lines: Collection[str] | Iterator[str]) -> list[str]:
    return [f"  {line}" for line in lines]


def _shown(value: Value) -> str:
    if is_dict(value):
        stated = {
            name: item
            for name, item in _flat_rule(value).items()
            if name != "name" and item not in (None, [], {})
        }
        return ", ".join(f"{name} {_shown(v)}" for name, v in stated.items())
    if is_list(value) and all(isinstance(item, str) for item in value):
        return ", ".join(map(str, value)) or "(none)"
    return value if isinstance(value, str) else render_value(value)


def _flat_rule(value: Mapping[str, Json]) -> dict[str, Json]:
    match = value.get(_LIFTED)
    rest = {name: item for name, item in value.items() if name != _LIFTED}
    return {**rest, **match} if is_dict(match) else dict(value)


def _setting(key: ResourceKey, path: FieldPath) -> str:
    """*path* in *key* as code writes it, without the Global Segment it may lie in."""
    text = setting_text(RESOURCES[key.kind], path)
    return text.removeprefix(_GLOBAL)


def _split(change: Change) -> Iterator[Change]:
    """*change*, or one per setting when both of its values are the settings of one."""
    if not (is_dict(change.before) and is_dict(change.after)):
        yield change
        return
    before, after = _flat_rule(change.before), _flat_rule(change.after)
    for name in dict.fromkeys([*before, *after]):
        was, now = before.get(name), after.get(name)
        if was != now:
            yield Change(change.object, f"{change.setting}.{name}", was, now)


def _changes(plan: Plan, edited: Collection[ResourceKey]) -> Iterator[Change]:
    for key, change in _of(plan, edited):
        if change.outcome is FieldOutcome.APPLY:
            where = _setting(key, change.path)
            if is_list(change.observed) and is_list(change.desired):
                where += " order"
            yield from _split(
                Change(label_of(key), where, change.observed, change.desired)
            )


def _of(
    plan: Plan, edited: Collection[ResourceKey]
) -> Iterator[tuple[ResourceKey, FieldChange]]:
    for found in plan.resources:
        if found.key in edited:
            yield from ((found.key, change) for change in found.changes)


def outside_changes(plan: Plan, edited: Collection[ResourceKey]) -> tuple[str, ...]:
    """Why *plan* cannot be sent: an edited object is not as the draft read it."""
    moved = [
        f"{label_of(key)}: {_setting(key, change.path)} changed in the VCO since the"
        " draft read it; open a new draft"
        for key, change in _of(plan, edited)
        if change.outcome in OUTSIDE
    ]
    gone = [
        f"{label_of(found.key)}: {found.reason or found.action}"
        for found in plan.resources
        if found.key in edited and found.action in {Action.MISSING, Action.REFUSE}
    ]
    return (*moved, *gone)


def _held(schedule: Schedule, edited: Collection[ResourceKey]) -> tuple[str, ...]:
    return tuple(
        f"{label_of(hold.resource)}: {_setting(hold.resource, hold.change.path)} cannot"
        f" be changed while {_setting(hold.resource, hold.field)}, which is saved"
        f" with it, cannot be read: {hold.change.reason}"
        for hold in schedule.held
        if hold.resource in edited and hold.cause is not HoldCause.UNREADABLE
    )


def draft_plan(
    plan: Plan, schedule: Schedule, edited: Collection[ResourceKey]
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
    return DraftPlan(
        tuple(_changes(plan, edited)),
        tuple(
            render_step(
                replace(step, completes=()) if isinstance(step, Write) else step
            )
            for step in schedule.steps
        ),
        tuple(
            f"{label_of(write.resource)} {write.source}:"
            f" {', '.join('.'.join(block) for block in write.completes)}"
            for write in writes
            if write.completes
        ),
    )
