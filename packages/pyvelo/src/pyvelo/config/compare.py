"""Compare previous, desired and observed values per field and per resource.

Previous is what was last applied, desired what the files state, observed what
the VCO holds; ABSENT is an ordinary value in each.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from pyvelo.config.flatten import FieldPath, Flat
from pyvelo.config.model import ResourceKey
from pyvelo.core.json import ABSENT, Value, same_json

_NOT_OURS = (
    "exists in the VCO but was not created from these files;"
    " importing it is not supported yet"
)
_FIXED = "fixed after creation; only the VCO changes it, then the files follow"
_FIXED_CHANGED = "a field fixed after creation changed; nothing is written"
_MISSING = "deleted in the VCO; retire it in target.yaml or restore it"
_VCO_CHANGED = "changed in the VCO since the last apply; adopt or roll back first"


class FieldOutcome(StrEnum):
    """What comparing one field's three values found."""

    NOTHING = "nothing"
    APPLY = "apply"
    DRIFT = "drift"
    CONVERGED = "converged"
    CONFLICT = "conflict"
    REFUSED = "refused"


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


def _same(a: Value, b: Value) -> bool:
    return a is b if a is ABSENT or b is ABSENT else same_json(a, b)


def compare_field(previous: Value, desired: Value, observed: Value) -> FieldOutcome:
    """The outcome whose equality pattern the three values match; never REFUSED."""
    if _same(previous, desired):
        return FieldOutcome.NOTHING if _same(previous, observed) else FieldOutcome.DRIFT
    if _same(previous, observed):
        return FieldOutcome.APPLY
    if _same(desired, observed):
        return FieldOutcome.CONVERGED
    return FieldOutcome.CONFLICT


def compare_resource(
    key: ResourceKey,
    previous: Flat | None,
    desired: Flat | None,
    observed: Flat | None,
    *,
    engine_created: bool,
) -> ResourceComparison:
    """The action for one resource and the changes behind it."""
    if desired is None and previous is None:
        return ResourceComparison(key, Action.NONE, ())
    if observed is None and previous is not None and desired is not None:
        return ResourceComparison(key, Action.MISSING, (), _MISSING)
    if observed is not None and previous is None and desired is not None:
        if not engine_created:
            return ResourceComparison(key, Action.REFUSE, (), _NOT_OURS)
        previous = observed
    fixed = (
        desired.fixed if desired is not None and observed is not None else frozenset()
    )
    values = [_leaves(previous), _leaves(desired), _leaves(observed)]
    changes = tuple(
        change
        for path in sorted(values[0].keys() | values[1].keys() | values[2].keys())
        if (change := _change(path, values, fixed))
    )
    action, reason = _action(desired, observed, {c.outcome for c in changes})
    return ResourceComparison(key, action, changes, reason)


_HELD = {FieldOutcome.DRIFT, FieldOutcome.CONFLICT}


def _action(
    desired: Flat | None, observed: Flat | None, outcomes: set[FieldOutcome]
) -> tuple[Action, str | None]:
    if desired is None and observed is None:
        return Action.FORGET, None
    if desired is None:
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


def _leaves(flat: Flat | None) -> Mapping[FieldPath, Value]:
    return flat.leaves if flat is not None else {}


def _change(
    path: FieldPath,
    values: list[Mapping[FieldPath, Value]],
    fixed: frozenset[FieldPath],
) -> FieldChange | None:
    p, d, o = (v.get(path, ABSENT) for v in values)
    outcome = compare_field(p, d, o)
    if outcome is FieldOutcome.NOTHING:
        return None
    if path in fixed and not _same(p, d) and not _same(o, d):
        return FieldChange(path, FieldOutcome.REFUSED, p, d, o, _FIXED)
    return FieldChange(path, outcome, p, d, o)
