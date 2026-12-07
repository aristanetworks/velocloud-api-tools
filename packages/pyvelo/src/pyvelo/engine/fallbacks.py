from dataclasses import dataclass
from typing import Literal

from pyvelo.engine import layers
from pyvelo.engine.annotations import ResetOnRemove
from pyvelo.engine.json import Absent, Json
from pyvelo.engine.normalize import default_of
from pyvelo.engine.paths import Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import Field, Object

type FallbackKind = Literal["value", "inherit", "absent", "none"]


@dataclass(frozen=True, slots=True)
class Fallback:
    kind: FallbackKind
    value: Json = None


def fallback(
    obj: Object,
    named: Field,
    path: Path,  # pyright: ignore[reportUnusedParameter]  # noqa: ARG001 (callers address the field)
    scope: Scope,
) -> Fallback:
    """What a field left out of a document reads as."""
    if scope.layer == "edge" and (
        layers.group_of(obj, named) is not None or layers.kind(named) == "inheritable"
    ):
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
    if layers.null_reads_as(named, scope) == "remove":
        return Fallback("absent")
    return Fallback("none")
