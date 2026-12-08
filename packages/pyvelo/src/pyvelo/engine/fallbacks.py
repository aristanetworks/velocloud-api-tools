from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from pyvelo.engine import layers
from pyvelo.engine.json import ABSENT, Absent, Json, Value, is_dict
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
    if layers.resets_on_remove(named):
        reset = layers.reset_json(named)
        return (
            Fallback("none") if isinstance(reset, Absent) else Fallback("value", reset)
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
