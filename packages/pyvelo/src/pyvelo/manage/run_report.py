"""What one apply did, and the report printed at its end.

unverified = a resource whose first reading came from the VCO, not a verified step.
"""

from collections.abc import Container, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Final, Literal, NamedTuple

from pyvelo.manage.changes import (
    CREATED,
    DELETED,
    Wording,
    changes_of,
    headed,
    text_lines,
)
from pyvelo.manage.checks.hubs_in_use import HubInUse
from pyvelo.manage.compare import Action, FieldChange, same_value
from pyvelo.manage.drift_report import drift_lines, drifted
from pyvelo.manage.execute import Executed
from pyvelo.manage.execute_context import call_fields
from pyvelo.manage.execute_record import read_back
from pyvelo.manage.flatten import FieldPath, path_order, render_path
from pyvelo.manage.guard import Guarded
from pyvelo.manage.high_availability_report import (
    StoredHighAvailability,
    stored_lines,
)
from pyvelo.manage.life import UNDER_CONSTRUCTION, Life
from pyvelo.manage.lifecycle import Refusal, scheduled_life
from pyvelo.manage.load import TARGET_FILE
from pyvelo.manage.model import ResourceKey, Target
from pyvelo.manage.model.target import ListName
from pyvelo.manage.operations import is_create, is_delete, is_rename
from pyvelo.manage.pending import Claims
from pyvelo.manage.plan import Plan, resource_order
from pyvelo.manage.renames import Renames
from pyvelo.manage.schedule import Schedule
from pyvelo.manage.schedule_io import render_schedule
from pyvelo.manage.snapshot import Snapshot
from pyvelo.manage.steps import Call, KeptWith, Step, binding_field, is_held_key

_IN_FILES: Final = Wording(
    lambda _, path: render_path(path),
    "the file has the new order",
    "the file has the new list",
)


type Made = Literal[Action.CREATE, Action.REMOVE]


class Written(NamedTuple):
    """What a run did to one object, as read back from the VCO."""

    key: ResourceKey
    action: Made | Literal[Action.UPDATE]
    changes: tuple[FieldChange, ...] = ()
    """The settings an update changed."""


class ListEntry(NamedTuple):
    """One object that a list in target.yaml names."""

    list_name: ListName
    key: ResourceKey


class Stuck(NamedTuple):
    """A resource with a change in the files that no step writes."""

    key: ResourceKey
    fields: tuple[FieldPath, ...]
    """The held fields the files change."""
    unfinished: bool = False
    """Whether its create has not finished, which the run could not change."""
    kept: tuple[KeptWith, ...] = ()
    """The keys the files remove and another resource keeps."""


def _step_fields(step: Step) -> frozenset[FieldPath]:
    if isinstance(step, Call):
        return call_fields(step.operation)
    return frozenset(binding_field(c.path) for c in step.changes)


def written_of(
    planned: Plan, steps: Sequence[Step], executed: Executed
) -> tuple[Written, ...]:
    """What the run of *steps* had done to each object at its last verified step.

    A setting counts by its reading, so one that another object's write removed does.
    """
    made: dict[ResourceKey, Made] = {}
    for step in steps[: executed.done]:
        if isinstance(step, Call) and is_create(step.operation):
            made[step.resource] = Action.CREATE
        elif isinstance(step, Call) and is_delete(step.operation):
            made[step.resource] = Action.REMOVE
    found: list[Written] = []
    for comparison in planned.resources:
        key = comparison.key
        if (action := made.get(key)) is not None:
            found.append(Written(key, action))
        elif changes := read_back(comparison.changes, executed.seen.get(key)):
            found.append(Written(key, Action.UPDATE, changes))
    return tuple(found)


def removable_entries(
    target: Target, lines: Container[ResourceKey]
) -> tuple[ListEntry, ...]:
    """Each entry of *target*'s lists with no line among *lines*, the state's."""
    return tuple(
        ListEntry(name, key)
        for name, keys in target.lists().items()
        for key in sorted(keys, key=resource_order)
        if key not in lines
    )


def stuck_of(
    scheduled: Schedule, by_key: Mapping[ResourceKey, Life]
) -> tuple[Stuck, ...]:
    """The resources that a held change, their own or another's, leaves stuck.

    A held key is stuck whatever its field's steps write: its put leaves the key. A
    resource held whole is stuck on each field the files change.
    """
    stepped: dict[ResourceKey, set[FieldPath]] = {}
    for step in scheduled.steps:
        stepped.setdefault(step.resource, set()).update(_step_fields(step))
    held: dict[ResourceKey, dict[FieldPath, set[FieldPath]]] = {}
    kept: dict[ResourceKey, dict[KeptWith, None]] = {}
    for hold in scheduled.held:
        if hold.kept_with is not None:
            kept.setdefault(hold.resource, {})[hold.kept_with] = None
        elif not same_value(hold.change.previous, hold.change.desired):
            fields = held.setdefault(hold.resource, {})
            field = (
                hold.field
                if is_held_key(hold.field)
                else binding_field(hold.change.path)
            )
            fields.setdefault(field, set()).add(hold.field or field)
    found: list[Stuck] = []
    for key in sorted(by_key, key=resource_order):
        fields, written, life = held.get(key, {}), stepped.get(key), by_key[key]
        keys = tuple(kept.get(key, ()))
        unwritten = fields.keys() | {one.entry for one in keys}
        if scheduled_life(life, held=unwritten, stepped=written) is Life.STUCK:
            paths = {
                p for f, ps in fields.items() if f not in (written or ()) for p in ps
            }
            found.append(
                Stuck(
                    key,
                    tuple(sorted(paths, key=path_order)),
                    unfinished=life in UNDER_CONSTRUCTION,
                    kept=keys,
                )
            )
    return tuple(found)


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
    """Resources whose wanted change is held, with no step planned."""
    renames: Renames | None = None
    """The renames the files state, as resolved against the state."""
    files: Mapping[ResourceKey, PurePosixPath] = field(
        default_factory=dict[ResourceKey, PurePosixPath]
    )
    """The file each resource the files state came from."""
    written: tuple[Written, ...] = ()
    """What the run did to each object, as read back from the VCO."""
    refusals: tuple[Refusal, ...] = ()
    """The resources whose life refused the run; *refused* says each as text."""
    in_use: tuple[HubInUse, ...] = ()
    """The stored rules that keep a hub's roles from being taken, as *refused* says."""
    forgotten: tuple[ResourceKey, ...] = ()
    """The listed objects the run stopped managing; each stays in the VCO."""
    removable: tuple[ListEntry, ...] = ()
    """The entries of the target's lists whose object the state no longer holds."""

    high_availability: tuple[StoredHighAvailability, ...] = ()
    """What is stored for each edge whose high availability the run changed."""
    snapshot: Snapshot | None = field(default=None, repr=False)
    """What a refused run read from the VCO, when it got that far."""

    @property
    def ok(self) -> bool:
        """Nothing refused, guarded, drifted or stuck, and every step done."""
        return (
            self.refused is None
            and not self.guarded
            and not self.stuck
            and not drifted(self.plan)
            and self.executed is not None
            and self.executed.stop is None
        )


def _stuck_lines(stuck: Stuck) -> Iterator[str]:
    label = stuck.key.label
    fields = ", ".join(render_path(f) for f in stuck.fields)
    if fields and stuck.unfinished:
        yield (
            f"{label}: its create has not finished: {fields} cannot be read,"
            " so its values are not recorded"
        )
    elif fields:
        yield (
            f"{label}: stuck: the files change {fields}, which cannot be"
            " read, and no step is planned for it"
        )
    for other, entry, waits_for in stuck.kept:
        verb, stays = (
            ("remove", "is kept") if waits_for is None else ("change", "waits")
        )
        yield (
            f"{label}: stuck: the files {verb} {render_path(entry)}, which {stays}"
            f" until {other.label} can be written"
        )


def _written_lines(written: Sequence[Written]) -> Iterator[str]:
    """A line per object made or deleted and per setting changed, by object."""
    lines: list[str] = []
    for key, action, changes in written:
        match action:
            case Action.CREATE:
                shown = [CREATED]
            case Action.REMOVE:
                shown = [DELETED]
            case Action.UPDATE:
                shown = text_lines(changes_of(key, key.label, changes, _IN_FILES))
        if shown:
            lines += headed(key.label, shown)
    if lines:
        yield from headed("changed", lines)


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


def render_report(report: RunReport, *, show_defaults: bool = False) -> str:
    """The schedule, what changed, why it ended, and what to know about the rest."""
    text = (
        ""
        if report.schedule is None
        else render_schedule(report.schedule, show_defaults=show_defaults)
    )
    lines = [
        *_written_lines(report.written),
        *stored_lines(report.high_availability),
    ]
    if report.refused is not None:
        lines.append(report.refused)
    stop = None if report.executed is None else report.executed.stop
    if stop is not None:
        lines.append(f"stopped at step {stop.step} ({stop.rendered}): {stop.reason}")
    lines.extend(drift_lines(report.plan, report.guarded, report.files))
    lines.extend(line for stuck in report.stuck for line in _stuck_lines(stuck))
    lines.extend(
        f"{key.label}: first reading taken unverified" for key in report.unverified
    )
    lines.extend(_claim_lines(report.claims))
    lines.extend(_rename_lines(report))
    lines.extend(
        f"{key.label}: no longer managed; nothing was sent for it"
        for key in report.forgotten
    )
    lines.extend(
        f"{name} in {TARGET_FILE} names {key.label}, which is not managed; the entry"
        " can be removed"
        for name, key in report.removable
    )
    return text + "".join(f"{line}\n" for line in lines)
