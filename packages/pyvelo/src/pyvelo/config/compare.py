"""Compare previous, desired and observed values per field and per resource.

Previous is what was last applied, desired what the files state, observed what
the VCO holds; ABSENT is an ordinary value in each. Under a field the read holds,
what the files left as it was is one held change at that field.
"""

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from enum import StrEnum

from pydantic import BaseModel

from pyvelo.config.flatten import (
    FieldPath,
    Flat,
    PathPattern,
    owned_when_stated_paths,
    starts_with,
)
from pyvelo.config.model import RESOURCES, ResourceKey
from pyvelo.core.json import ABSENT, Value, same_json

_NOT_OURS = (
    "exists in the VCO but was not created from these files;"
    " importing it is not supported yet"
)
_FIXED = "fixed after creation; only the VCO changes it, then the files follow"
_FIXED_CHANGED = "a field fixed after creation changed; nothing is written"
_MISSING = "deleted in the VCO; retire it in target.yaml or restore it"
_VCO_CHANGED = "changed in the VCO since the last apply; adopt or roll back first"
_HELD_DELETE = "holds what the files cannot state; deleting it is refused"
_ABANDONED = "created by an unfinished run and no longer in the files; deleted"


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
    reason: str | None = None
    new: bool = False
    abandoned: bool = False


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


def compare_resource(  # noqa: PLR0913 (key, three values and two keyword options)
    key: ResourceKey,
    previous: Flat | None,
    desired: Flat | None,
    observed: Flat | None,
    *,
    engine_created: bool,
    held: Mapping[FieldPath, str] | None = None,
) -> ResourceComparison:
    """The action for one resource and the changes behind it."""
    held = held or {}
    recorded = previous
    unrecorded = engine_created and previous is None and observed is not None
    if desired is None and previous is None:
        if not unrecorded:
            return ResourceComparison(key, Action.NONE, ())
        previous = observed
    if observed is None and previous is not None and desired is not None:
        return ResourceComparison(key, Action.MISSING, (), _MISSING)
    if observed is not None and previous is None and desired is not None:
        if not engine_created:
            return ResourceComparison(key, Action.REFUSE, (), _NOT_OURS)
        previous = observed
    fixed = (
        desired.fixed if desired is not None and observed is not None else frozenset()
    )
    left = _left(RESOURCES[key.kind], (previous, desired, observed), desired)
    values = [_leaves(f, left, desired) for f in (previous, desired, observed)]
    if previous is not recorded:
        values[0] = {
            p: v
            for p, v in values[0].items()
            if not any(starts_with(p, u) for u in left)
        }
    paths = sorted(values[0].keys() | values[1].keys() | values[2].keys())
    changes = tuple(sorted(_changes(paths, values, fixed, held, left), key=_path))
    action, reason = _action(
        desired, observed, {c.outcome for c in changes}, holds=bool(held)
    )
    abandoned = action is Action.REMOVE and unrecorded
    if abandoned:
        reason = _ABANDONED
    new = action is Action.CREATE or (
        unrecorded and desired is not None and action is not Action.REFUSE
    )
    return ResourceComparison(key, action, changes, reason, new, abandoned)


_HELD = {FieldOutcome.DRIFT, FieldOutcome.CONFLICT, FieldOutcome.HELD}


def _action(
    desired: Flat | None,
    observed: Flat | None,
    outcomes: set[FieldOutcome],
    *,
    holds: bool,
) -> tuple[Action, str | None]:
    if desired is None and observed is None:
        return Action.FORGET, None
    if desired is None:
        if holds:
            return Action.REFUSE, _HELD_DELETE
        held = outcomes & _HELD
        return (Action.REFUSE, _VCO_CHANGED) if held else (Action.REMOVE, None)
    if observed is None:
        return Action.CREATE, None
    action = _written(outcomes)
    return action, _FIXED_CHANGED if action is Action.REFUSE else None


def _written(outcomes: set[FieldOutcome]) -> Action:
    if FieldOutcome.REFUSED in outcomes:
        return Action.REFUSE
    if FieldOutcome.APPLY in outcomes:
        return Action.UPDATE
    if outcomes & _HELD:
        return Action.DRIFT
    return Action.CONVERGED if outcomes else Action.NONE


def _left(
    model: type[BaseModel], flats: tuple[Flat | None, ...], desired: Flat | None
) -> frozenset[FieldPath]:
    found = {
        path[: len(pattern)]
        for flat in flats
        if flat is not None
        for path in flat.leaves
        for pattern in owned_when_stated_paths(model)
        if _matches(pattern, path)
    }
    if desired is not None:
        found |= desired.left
    stated = desired.leaves if desired is not None else {}
    return frozenset(u for u in found if not any(starts_with(p, u) for p in stated))


def _matches(pattern: PathPattern, path: FieldPath) -> bool:
    head = path[: len(pattern)]
    return len(head) == len(pattern) and all(
        k in (None, p) for k, p in zip(pattern, head, strict=True)
    )


def _leaves(
    flat: Flat | None, left: frozenset[FieldPath], desired: Flat | None
) -> Mapping[FieldPath, Value]:
    if flat is None:
        return {}
    leaves: dict[FieldPath, Value] = dict(flat.leaves)
    for owner in {u[:-1] for u in left}:
        under = [p for p in flat.leaves if starts_with(p, owner)]
        if (
            under
            and all(any(starts_with(p, u) for u in left) for p in under)
            and desired is not None
            and desired.leaves.get(owner) == {}
        ):
            leaves[owner] = {}
    return leaves


def _path(change: FieldChange) -> FieldPath:
    return change.path


def _changes(
    paths: Iterable[FieldPath],
    values: list[Mapping[FieldPath, Value]],
    fixed: frozenset[FieldPath],
    held: Mapping[FieldPath, str],
    left: frozenset[FieldPath],
) -> Iterator[FieldChange]:
    whole: set[FieldPath] = set()
    for path in paths:
        change = _change(path, values, fixed, held, left)
        if change is None or change.path in whole:
            continue
        if change.path in held:
            whole.add(change.path)
        yield change


def _change(
    path: FieldPath,
    values: list[Mapping[FieldPath, Value]],
    fixed: frozenset[FieldPath],
    held: Mapping[FieldPath, str],
    left: frozenset[FieldPath],
) -> FieldChange | None:
    p, d, o = (v.get(path, ABSENT) for v in values)
    outcome = compare_field(p, d, o)
    if outcome is FieldOutcome.NOTHING:
        return None
    if d is ABSENT and any(starts_with(path, f) for f in left):
        if p is ABSENT:
            return None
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
