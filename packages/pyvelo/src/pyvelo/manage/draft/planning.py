"""What a draft would change, as a caller reads it before sending anything."""

from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass, replace
from typing import Final, override

from pyvelo.core.json import ABSENT, Json, Value, is_dict, is_list
from pyvelo.manage.compare import (
    OUTSIDE,
    Action,
    FieldChange,
    FieldOutcome,
    same_value,
)
from pyvelo.manage.draft.listed import entry_lines, move_lines, moved, place
from pyvelo.manage.draft.loading import label_of
from pyvelo.manage.draft.nodes import is_named_list, setting_text
from pyvelo.manage.flatten import FieldPath, Flat, render_value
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
class AddedItem(Change):
    """An item added to a list where the order counts."""

    place: str
    """Where it goes: first, or after another."""

    @override
    def __str__(self) -> str:
        """One line, with its place."""
        return f"+ {self.setting}, {self.place}: {_shown(self.after)}"


@dataclass(frozen=True)
class OrderChange(Change):
    """Items of a list in another order: the names before and after."""

    @override
    def __str__(self) -> str:
        """A line per item, or block of them, that moved."""
        return "\n".join(
            move_lines(self.setting, _names(self.before), _names(self.after))
        )


@dataclass(frozen=True)
class EntriesChange(Change):
    """A list of entries without names: all of them before and after."""

    @override
    def __str__(self) -> str:
        """A line per entry removed or added."""
        before = self.before if is_list(self.before) else []
        after = self.after if is_list(self.after) else []
        return "\n".join(entry_lines(self.setting, before, after, _shown))


def _names(value: Value) -> list[str]:
    return [str(name) for name in value] if is_list(value) else []


@dataclass(frozen=True)
class DraftPlan:
    """What a draft would change and send; print it to read it."""

    changes: tuple[Change, ...] = ()
    """Each setting that changes."""
    calls: tuple[str, ...] = ()
    """Each write, in the order sent."""
    filled: tuple[str, ...] = ()
    """The defaults the writes also add, as a save in the VCO's own pages does."""
    notes: tuple[str, ...] = ()
    """What the VCO also records that the changes do not show."""
    refused: tuple[str, ...] = ()
    """Why nothing can be sent; empty when it can."""

    @override
    def __str__(self) -> str:
        """The refusals, or the changes by object, then the writes."""
        if self.refused:
            return "\n".join(["refused; nothing can be sent", *_indented(self.refused)])
        if not self.changes:
            return "no changes"
        lines = [*change_lines(self.changes), "writes", *_indented(self.calls)]
        if self.notes:
            lines += ["note", *_indented(self.notes)]
        if self.filled:
            lines += ["also adds these defaults, as a save in the VCO does"]
            lines += _indented(self.filled)
        return "\n".join(lines)


def change_lines(changes: Collection[Change]) -> list[str]:
    """*changes* as text, under the object each is of."""
    lines: list[str] = []
    for name in dict.fromkeys(change.object for change in changes):
        lines.append(name)
        for change in changes:
            if change.object == name:
                lines += _indented(str(change).splitlines())
    return lines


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


def _or_absent(value: Json) -> Value:
    return ABSENT if value is None else value


def _split(change: Change) -> Iterator[Change]:
    """*change*, or one per setting when both of its values are the settings of one."""
    if not (is_dict(change.before) and is_dict(change.after)):
        yield change
        return
    before, after = _flat_rule(change.before), _flat_rule(change.after)
    for name in dict.fromkeys([*before, *after]):
        was, now = (_or_absent(v.get(name)) for v in (before, after))
        if was != now:
            yield Change(change.object, f"{change.setting}.{name}", was, now)


def _changes(plan: Plan, edited: Collection[ResourceKey]) -> Iterator[Change]:
    applied = [
        (key, change)
        for key, change in _of(plan, edited)
        if change.outcome is FieldOutcome.APPLY
    ]
    orders = {
        (key, change.path): _names(change.desired)
        for key, change in applied
        if is_named_list(RESOURCES[key.kind], change.path)
    }
    for key, change in applied:
        label, setting = label_of(key), _setting(key, change.path)
        before, after = change.observed, change.desired
        if (key, change.path) in orders:
            if moved(_names(before), _names(after)):
                yield OrderChange(label, setting, before, after)
        elif before is ABSENT and (names := orders.get((key, change.path[:-1]))):
            at = place(names, names.index(change.path[-1]) + 1)
            yield AddedItem(label, setting, before, after, at)
        elif _has_entries(before) or _has_entries(after):
            yield EntriesChange(label, setting, before, after)
        elif {} not in (before, after):
            yield from _split(Change(label, setting, before, after))


def _has_entries(value: Value) -> bool:
    return is_list(value) and any(is_dict(entry) for entry in value)


def _notes(changes: Collection[Change]) -> Iterator[str]:
    """That a new or renamed rule's comments are saved as the caller's, now."""
    for change in changes:
        rule = change.after if change.before is ABSENT else None
        if is_dict(rule) and rule.get("comments"):
            yield (
                f"{change.object}: the comments of {change.setting}, a new or renamed"
                " rule, are saved with your name and today's date"
            )


def _of(
    plan: Plan, edited: Collection[ResourceKey]
) -> Iterator[tuple[ResourceKey, FieldChange]]:
    for found in plan.resources:
        if found.key in edited:
            yield from ((found.key, change) for change in found.changes)


def outside_changes(plan: Plan, edited: Mapping[ResourceKey, Flat]) -> tuple[str, ...]:
    """Why *plan* cannot be sent: an edited object is not as the draft read it.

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
    return (*unread, *changed, *gone)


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
    changes = tuple(_changes(plan, edited))
    return DraftPlan(
        changes,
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
        tuple(_notes(changes)),
    )
