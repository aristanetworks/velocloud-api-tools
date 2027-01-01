"""Compare previous, desired and observed values per field and per resource.

Previous is what was last applied, desired what the files state, observed what
the VCO holds; ABSENT is an ordinary value in each. Under a field the read holds,
what the files left as it was is one held change at that field.
"""

from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Final

from pyvelo.core.json import ABSENT, Value, same_json
from pyvelo.manage.flatten import (
    FieldPath,
    Flat,
    Leaves,
    entry_of,
    path_order,
    starts_with,
)
from pyvelo.manage.life import Life
from pyvelo.manage.model import RESOURCES, ResourceKey
from pyvelo.manage.model.common import NAME
from pyvelo.manage.owned import Owned, owned

_FIXED = "fixed after creation; only the VCO changes it, then the files follow"
_ABANDONED = "created by an unfinished run and no longer in the files; deleted"

ROLL_BACK_OR_RESTORE: Final = "roll back to delete it, or restore its file to keep it"
"""How to settle a retired resource that may have changed in the VCO."""


class RefusalKind(StrEnum):
    """Why a resource is refused, as the plan says it."""

    NOT_OURS = (
        "exists in the VCO but was not created from these files;"
        " importing it is not supported yet"
    )
    FIXED_CHANGED = "a field fixed after creation changed; nothing is written"
    RETIRED_CHANGED = f"changed in the VCO since the last apply; {ROLL_BACK_OR_RESTORE}"
    HELD_DELETE = (
        "holds what the files cannot state, so it is not deleted; move it from retire"
        " to stop_managing in target.yaml to leave it in the VCO"
    )
    UNFINISHED_HELD_DELETE = (
        "its create has not finished and it holds what the files cannot state, so it is"
        " not deleted; put its file back and apply to finish it, or delete it in the"
        " VCO"
    )
    NOT_RETIRED = (
        "no longer in the files; list it in target.yaml under retire to delete it,"
        " or under stop_managing to leave it in the VCO"
    )
    CLAIMED = (
        "an apply stopped before it learned the ID of the object it was creating; this"
        " one was found by its name, so someone else may have made it; list it in"
        " target.yaml under retire to delete it, or under stop_managing to leave it in"
        " the VCO"
    )
    MISSING = (
        "deleted in the VCO; take its file out and apply, then put it back to create"
        " the object again"
    )
    UNRECORDED = (
        "has an ID line but no recorded values, so pyvelo cannot tell what it applied;"
        " take it out of the files and list it under stop_managing in target.yaml"
    )


RENAMED_OUTSIDE: Final = "renamed outside the run to {}"
_RENAMED_RETIRED = f"{RENAMED_OUTSIDE}; retired, so deleted"


class FieldOutcome(StrEnum):
    """What comparing one field's three values found."""

    NOTHING = "nothing"
    APPLY = "apply"
    DRIFT = "drift"
    CONVERGED = "converged"
    CONFLICT = "conflict"
    REFUSED = "refused"
    HELD = "held"
    RELEASED = "released"


OUTSIDE: Final = frozenset({FieldOutcome.DRIFT, FieldOutcome.CONFLICT})
"""The outcomes of a field changed outside the run: what adopt and roll back settle."""


class Action(StrEnum):
    """What to do with one resource."""

    NONE = "none"
    CREATE = "create"
    UPDATE = "update"
    REMOVE = "remove"
    FORGET = "forget"
    MISSING = "missing"
    REFUSE = "refuse"
    DRIFT = "drift"
    CONVERGED = "converged"


@dataclass(frozen=True)
class FieldChange:
    """One field whose previous, desired and observed values are not all equal."""

    path: FieldPath
    outcome: FieldOutcome
    previous: Value
    desired: Value
    observed: Value
    reason: str | None = None


@dataclass(frozen=True)
class ResourceComparison:
    """One resource's action and its field changes, sorted by path."""

    key: ResourceKey
    action: Action
    changes: tuple[FieldChange, ...]
    life: Life
    reason: str | None = None

    @property
    def refusal(self) -> RefusalKind | None:
        """Why the resource is refused, when its reason is a refusal."""
        return self.reason if isinstance(self.reason, RefusalKind) else None


def vlans_changed(changes: Iterable[FieldChange], vlans: FieldPath) -> set[int]:
    """The IDs of the VLANs in the map at *vlans* that *changes* touch."""
    entries = (entry_of(change.path, vlans) for change in changes)
    return {int(entry) for entry in entries if entry is not None}


def same_value(a: Value, b: Value) -> bool:
    """Whether *a* and *b* are one value; ABSENT equals only itself."""
    return a is b if a is ABSENT or b is ABSENT else same_json(a, b)


def compare_field(previous: Value, desired: Value, observed: Value) -> FieldOutcome:
    """The outcome whose equality pattern the three values match; never REFUSED."""
    if same_value(previous, desired):
        return (
            FieldOutcome.NOTHING
            if same_value(previous, observed)
            else FieldOutcome.DRIFT
        )
    if same_value(previous, observed):
        return FieldOutcome.APPLY
    if same_value(desired, observed):
        return FieldOutcome.CONVERGED
    return FieldOutcome.CONFLICT


def same_at(path: FieldPath, one: Leaves, other: Leaves) -> bool:
    """Whether *one* and *other* hold the same value at *path*, or neither has one."""
    return same_value(one.get(path, ABSENT), other.get(path, ABSENT))


def differences(wanted: Leaves, stored: Leaves) -> Iterator[FieldChange]:
    """Each leaf of *wanted* or *stored* that is not the same in both, as a change."""
    for path in dict.fromkeys((*wanted, *stored)):
        if not same_at(path, wanted, stored):
            now = stored.get(path, ABSENT)
            new = wanted.get(path, ABSENT)
            yield FieldChange(path, FieldOutcome.APPLY, now, new, now)


def compare_resource(  # noqa: PLR0913 (key, three values and four keyword options)
    key: ResourceKey,
    previous: Flat | None,
    desired: Flat | None,
    observed: Flat | None,
    *,
    unfinished: bool,
    life: Life,
    held: Mapping[FieldPath, str] | None = None,
    retired: bool = False,
) -> ResourceComparison:
    """The action for one resource and the changes behind it."""
    held = held or {}
    recorded = previous
    refused = _early_refusal(
        recorded, desired, observed, life=life, unfinished=unfinished, retired=retired
    )
    if refused is not None:
        action = Action.MISSING if refused is RefusalKind.MISSING else Action.REFUSE
        return ResourceComparison(key, action, (), life, refused)
    if previous is None and (desired is not None or unfinished):
        previous = observed
    if desired is None and previous is None:
        return ResourceComparison(key, Action.NONE, (), life)
    fixed = (
        desired.fixed if desired is not None and observed is not None else frozenset()
    )
    rule = owned(
        RESOURCES[key.kind],
        previous,
        desired,
        observed,
        stand_in=previous is not recorded,
    )
    changes = tuple(
        sorted(_changes(rule, fixed, held), key=lambda c: path_order(c.path))
    )
    renamed = _name_conflict(changes) if desired is None else None
    as_removed = changes if renamed is None else tuple(map(_dropping_name, changes))
    action, refusal = _action(
        desired,
        observed,
        {c.outcome for c in as_removed},
        holds=bool(held),
        recorded=recorded is not None,
    )
    if action is not Action.REMOVE:
        return ResourceComparison(key, action, changes, life, refusal)
    reason: str | None = None
    if recorded is None and not retired:
        reason = _ABANDONED
    elif renamed is not None:
        reason = _RENAMED_RETIRED.format(renamed.observed)
    return ResourceComparison(key, action, as_removed, life, reason)


def _early_refusal(  # noqa: PLR0913 (three values and three keyword options)
    recorded: Flat | None,
    desired: Flat | None,
    observed: Flat | None,
    *,
    life: Life,
    unfinished: bool,
    retired: bool,
) -> RefusalKind | None:
    """Why the resource is refused before its fields are compared, if it is."""
    if life is Life.UNRECORDED:
        return RefusalKind.UNRECORDED
    if observed is None:
        gone = recorded is not None and desired is not None
        return RefusalKind.MISSING if gone else None
    if desired is None:
        unlisted = recorded is not None and not retired
        return RefusalKind.NOT_RETIRED if unlisted else None
    if recorded is None and not unfinished:
        return RefusalKind.NOT_OURS
    return None


def reapplied(
    comparison: ResourceComparison, paths: Collection[FieldPath]
) -> ResourceComparison:
    """*comparison* with its drift or conflict at *paths* applied from the files."""
    changes = tuple(
        replace(c, outcome=FieldOutcome.APPLY)
        if c.outcome in OUTSIDE and c.path in paths
        else c
        for c in comparison.changes
    )
    if changes == comparison.changes:
        return comparison
    action = _written({c.outcome for c in changes})
    reason = comparison.reason if action is Action.REFUSE else None
    return replace(comparison, action=action, changes=changes, reason=reason)


def _name_conflict(changes: tuple[FieldChange, ...]) -> FieldChange | None:
    return next(
        (c for c in changes if c.path == NAME and c.outcome is FieldOutcome.CONFLICT),
        None,
    )


def _dropping_name(change: FieldChange) -> FieldChange:
    return (
        replace(change, outcome=FieldOutcome.APPLY) if change.path == NAME else change
    )


_HELD: Final = OUTSIDE | {FieldOutcome.HELD}


def _action(
    desired: Flat | None,
    observed: Flat | None,
    outcomes: set[FieldOutcome],
    *,
    holds: bool,
    recorded: bool,
) -> tuple[Action, RefusalKind | None]:
    if desired is None and observed is None:
        return Action.FORGET, None
    if desired is None:
        if holds:
            return Action.REFUSE, (
                RefusalKind.HELD_DELETE
                if recorded
                else RefusalKind.UNFINISHED_HELD_DELETE
            )
        held = outcomes & _HELD
        return (
            (Action.REFUSE, RefusalKind.RETIRED_CHANGED)
            if held
            else (Action.REMOVE, None)
        )
    if observed is None:
        return Action.CREATE, None
    action = _written(outcomes)
    return action, RefusalKind.FIXED_CHANGED if action is Action.REFUSE else None


def _written(outcomes: set[FieldOutcome]) -> Action:
    if FieldOutcome.REFUSED in outcomes:
        return Action.REFUSE
    if FieldOutcome.APPLY in outcomes:
        return Action.UPDATE
    if outcomes & _HELD:
        return Action.DRIFT
    return Action.CONVERGED if outcomes else Action.NONE


def _changes(
    rule: Owned,
    fixed: frozenset[FieldPath],
    held: Mapping[FieldPath, str],
) -> Iterator[FieldChange]:
    whole: set[FieldPath] = set()
    for path in rule.paths:
        change = _change(path, rule, fixed, held)
        if change is None or change.path in whole:
            continue
        if change.path in held:
            whole.add(change.path)
        yield change


def _change(
    path: FieldPath,
    rule: Owned,
    fixed: frozenset[FieldPath],
    held: Mapping[FieldPath, str],
) -> FieldChange | None:
    p, d, o = (
        v.get(path, ABSENT) for v in (rule.previous, rule.desired, rule.observed)
    )
    outcome = compare_field(p, d, o)
    if outcome is FieldOutcome.NOTHING:
        return None
    verdict = rule.verdict(path)
    if verdict == "nothing":
        return None
    if verdict == "released":
        return FieldChange(path, FieldOutcome.RELEASED, p, d, o)
    hold = next(((f, r) for f, r in held.items() if starts_with(path, f)), None)
    unread = o is ABSENT and hold is not None
    if path in fixed and not unread and not same_value(p, d) and not same_value(o, d):
        return FieldChange(path, FieldOutcome.REFUSED, p, d, o, _FIXED)
    change = FieldChange(path, outcome, p, d, o)
    return _held(change, *hold) if hold is not None else change


def _held(change: FieldChange, field: FieldPath, reason: str) -> FieldChange:
    if change.outcome is FieldOutcome.DRIFT:
        return FieldChange(field, FieldOutcome.HELD, ABSENT, ABSENT, ABSENT, reason)
    return replace(change, outcome=FieldOutcome.HELD, reason=reason)
