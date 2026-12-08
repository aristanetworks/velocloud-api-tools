from dataclasses import dataclass
from typing import Literal

from pyvelo.engine import layers
from pyvelo.engine.annotations import ResetOnRemove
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
