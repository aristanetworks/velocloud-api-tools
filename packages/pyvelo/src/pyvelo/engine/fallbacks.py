from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from pyvelo.engine import layers
from pyvelo.engine.annotations import ResetOnRemove, UsedOnlyWhen
from pyvelo.engine.json import ABSENT, Absent, Json, Value, is_dict, same_json
from pyvelo.engine.normalize import default_of
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import Field, Object

type FallbackKind = Literal["value", "inherit", "absent", "none"]


@dataclass(frozen=True, slots=True)
class Fallback:
    kind: FallbackKind
    value: Json = None


def _inherits(obj: Object, named: Field, scope: Scope) -> bool:
    return scope.layer == "edge" and (
        layers.group_of(obj, named) is not None or layers.kind(named) == "inheritable"
    )


def fallback(obj: Object, named: Field, scope: Scope) -> Fallback:
    """What a field left out of a document reads as."""
    if _inherits(obj, named, scope):
        return Fallback("inherit")
    reset = named.annotation(ResetOnRemove)
    if reset is not None:
        return (
            Fallback("none")
            if isinstance(reset.json, Absent)
            else Fallback("value", reset.json)
        )
    default = default_of(named, scope)
    if not isinstance(default, Absent):
        return Fallback("value", default)
    if not named.required:
        return Fallback("absent")
    return Fallback("none")


def baseline(obj: Object, named: Field, template: Value, scope: Scope) -> Fallback:
    """A left-out field: inherited on an edge, else its template, else its fallback."""
    if _inherits(obj, named, scope):
        return Fallback("inherit")
    held = named.held_value(template) if is_dict(template) else ABSENT
    if not isinstance(held, Absent):
        return Fallback("value", held)
    return fallback(obj, named, scope)


type Holding = tuple[Object, Mapping[str, Json]]


def sibling(at: Holding, wire: str, scope: Scope) -> Value:
    """The value of the field *wire* beside a field: as held, else its default."""
    node, value = at
    named = node.by_wire_or_key.get(wire)
    if named is None:
        return value.get(wire, ABSENT)
    held = named.held_value(value)
    return default_of(named, scope) if isinstance(held, Absent) else held


def condition_holds(
    used: UsedOnlyWhen,
    at: Holding,
    holders: Sequence[Mapping[str, Json]],
    scope: Scope,
) -> bool:
    """Whether *used* holds; *holders* ends with the object holding the field."""
    if used.above:
        if len(holders) <= used.above:
            return True
        now = holders[-1 - used.above].get(used.field, ABSENT)
    else:
        now = sibling(at, used.field, scope)

    def among(values: tuple[Json, ...]) -> bool:
        return not isinstance(now, Absent) and any(same_json(now, v) for v in values)

    return not ((used.values and not among(used.values)) or among(used.unless))


def field_used(
    named: Field,
    at: Holding,
    holders: Sequence[Mapping[str, Json]],
    scope: Scope,
) -> bool:
    """Whether every ``UsedOnlyWhen`` condition of *named* holds."""
    return all(
        condition_holds(used, at, holders, scope)
        for used in named.annotations
        if isinstance(used, UsedOnlyWhen)
    )


def section_off(
    named: Field,
    at: Holding,
    holders: Sequence[Mapping[str, Json]],
    scope: Scope,
) -> bool:
    """Whether a section switch of *named* turns it off."""
    return any(
        isinstance(used, UsedOnlyWhen)
        and used.section
        and not condition_holds(used, at, holders, scope)
        for used in named.annotations
    )
