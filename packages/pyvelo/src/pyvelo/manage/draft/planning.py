"""What a draft would change, as a caller reads it before sending anything."""

from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from typing import Final, NamedTuple, override

from pyvelo.core.json import ABSENT
from pyvelo.manage.changes import (
    Change,
    WholeObject,
    Wording,
    change_lines,
    changes_of,
    indented,
)
from pyvelo.manage.compare import (
    OUTSIDE,
    Action,
    FieldChange,
    FieldOutcome,
    RefusalKind,
    ResourceComparison,
    same_value,
)
from pyvelo.manage.draft.fields import code_text, only_choices
from pyvelo.manage.draft.loading import REOPEN, SINCE, group_keys, group_named, label_of
from pyvelo.manage.execute_context import call_fields
from pyvelo.manage.flatten import FieldPath, Flat, is_model
from pyvelo.manage.life import Life
from pyvelo.manage.lifecycle import Refusal, Refusing
from pyvelo.manage.model import RESOURCES, ResourceKey
from pyvelo.manage.model.vlan import vlan_label
from pyvelo.manage.model_path import known_steps
from pyvelo.manage.operations import is_group_update
from pyvelo.manage.ownership import is_object_group
from pyvelo.manage.plan import Plan
from pyvelo.manage.rule_comments import comments_added
from pyvelo.manage.schedule import Schedule
from pyvelo.manage.snapshot import MODULE_NAMES, Snapshot, vco_id, vco_name
from pyvelo.manage.steps import (
    Hold,
    HoldCause,
    Step,
    Write,
    count_of_defaults,
    render_step,
    source_of,
)
from pyvelo.wire.fills import block_name

_LOST: Final[Mapping[Refusing, str]] = {
    Life.REPLACED: "replaced",
    Life.LOST: "deleted",
}


@dataclass(frozen=True)
class AddedDefaults:
    """The defaults one write also adds, as a save in the VCO's own pages does."""

    object: str
    """The object, such as profile Branch."""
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


def _shared(plan: Plan, edited: Collection[ResourceKey]) -> Iterator[str]:
    for found in plan.resources:
        if (
            found.key in edited
            and is_object_group(found.key.kind)
            and found.action is Action.UPDATE
        ):
            yield (
                f"{label_of(found.key)}: shared, so the change reaches every rule that"
                " uses it"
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


def renamed_groups(
    snapshot: Snapshot, ids: Mapping[ResourceKey, int]
) -> tuple[str, ...]:
    """That an object group of *ids* has another name in *snapshot*, for each."""
    names = {
        (kind, vco_id(row)): vco_name(row)
        for kind, rows in snapshot.as_read.object_groups.items()
        for row in rows.values()
    }
    return tuple(
        f"{label_of(key)}: renamed {SINCE}"
        for key, number in ids.items()
        if names.get((key.kind, number), key.name) != key.name
    )


def _changes(found: ResourceComparison) -> Iterator[Change]:
    key, label = found.key, label_of(found.key)
    offered = [change for change in found.changes if _offered(key, change)]
    if found.action in {Action.CREATE, Action.REMOVE}:
        new = found.action is Action.CREATE
        names = (ABSENT, key.name) if new else (key.name, ABSENT)
        yield WholeObject(label, "name", *names)
        offered = [c for c in offered if source_of(key.kind, c.path) is not None]
    yield from changes_of(key, label, offered, _IN_CODE)


def names_taken(snapshot: Snapshot, new: Iterable[ResourceKey]) -> tuple[str, ...]:
    """Why *new* groups cannot be created: *snapshot* now lists their names."""
    listed = group_keys(
        {
            "AddressGroup": snapshot.address_group_names.values(),
            "ServiceGroup": snapshot.service_group_names.values(),
        }
    )
    return tuple(
        f"{label_of(key)}: the VCO now has {label_of(held)} under this name"
        for key in new
        if (held := group_named(key.name, listed)) is not None
    )


def already_gone(plan: Plan, deleted: Iterable[ResourceKey]) -> tuple[str, ...]:
    """Which *deleted* objects someone else has deleted: *plan* leaves them out."""
    planned = {found.key for found in plan.resources}
    return tuple(
        f"{label_of(key)}: deleted {SINCE}" for key in deleted if key not in planned
    )


def _told(found: ResourceComparison) -> str:
    """Why *found* is refused, as a draft says it."""
    match found.refusal:
        case RefusalKind.NOT_OURS:
            return f"created {REOPEN}"
        case RefusalKind.HELD_DELETE:
            return "not deleted, as some of its entries cannot be read"
        case _:
            return found.reason or found.action


def lost_objects(refusals: Iterable[Refusal]) -> tuple[str, ...]:
    """Why no plan could be made: each object that is no longer the one read."""
    return tuple(f"{label_of(r.key)}: {_LOST[r.life]} {REOPEN}" for r in refusals)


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
        f"{label_of(key)}: {_setting(key, change.path)} changed {REOPEN}"
        for key, change in _of(plan, edited)
        if change.outcome in OUTSIDE
    ]
    gone = [
        f"{label_of(found.key)}: deleted {REOPEN}"
        for found in plan.resources
        if found.action is Action.MISSING
    ]
    renamed = [
        f"{label_of(found.key)}: renamed {REOPEN}"
        for found in plan.resources
        if found.action is Action.REMOVE and found.reason is not None
    ]
    refused = [
        f"{label_of(found.key)}: {_told(found)}"
        for found in plan.resources
        if found.key in edited
        and found.action is Action.REFUSE
        and found.refusal is not RefusalKind.RETIRED_CHANGED
    ]
    return (*unread, *changed, *gone, *renamed, *refused)


def _why_held(hold: Hold) -> str:
    setting = f"{label_of(hold.resource)}: {_setting(hold.resource, hold.change.path)}"
    if hold.kept_with is None:
        return (
            f"{setting} cannot be changed while {_setting(hold.resource, hold.field)},"
            f" which is saved with it, cannot be read: {hold.change.reason}"
        )
    other, entry, waits_for = hold.kept_with
    done, vlan = (
        ("removed", vlan_label(int(entry[-1])))
        if waits_for is None
        else ("changed", waits_for)
    )
    return (
        f"{setting} cannot be {done} while {label_of(other)} keeps {vlan}:"
        f" its {_setting(other, hold.field)} cannot be read: {hold.change.reason}"
    )


def _held(schedule: Schedule, edited: Collection[ResourceKey]) -> tuple[str, ...]:
    return tuple(
        _why_held(hold)
        for hold in schedule.held
        if hold.resource in edited and hold.cause is not HoldCause.UNREADABLE
    )


class SentCalls(NamedTuple):
    """The calls that steps send: an object group's updates go out as one."""

    lines: tuple[str, ...]
    """Each call, in the order sent."""
    numbers: tuple[int, ...]
    """The number, from 1, of the call that sends each step."""


def sent_calls(steps: Iterable[Step]) -> SentCalls:
    """The calls that *steps* send."""
    lines: list[str] = []
    numbers: list[int] = []
    updated: dict[ResourceKey, int] = {}
    for step in steps:
        if isinstance(step, Write):
            lines.append(render_step(replace(step, completes=())))
        elif not is_group_update(step.operation):
            lines.append(render_step(step))
        elif step.resource not in updated:
            lines.append(render_step(step))
            updated[step.resource] = len(lines)
        else:
            fields = ", ".join(path[-1] for path in call_fields(step.operation))
            lines[updated[step.resource] - 1] += f", {fields}"
            numbers.append(updated[step.resource])
            continue
        numbers.append(len(lines))
    return SentCalls(tuple(lines), tuple(numbers))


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
        for change in _changes(found)
    )
    return DraftPlan(
        changes,
        sent_calls(schedule.steps).lines,
        tuple(
            AddedDefaults(
                label_of(write.resource),
                MODULE_NAMES[write.source],
                tuple(map(block_name, write.completes)),
            )
            for write in writes
            if write.completes
        ),
        (*_notes(plan, edited), *_shared(plan, edited)),
    )
