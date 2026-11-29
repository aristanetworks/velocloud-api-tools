from pyvelo.engine.annotations import (
    LegacyContextDefault,
    LegacyEdgeLocal,
    LegacyOverrideFlag,
)
from pyvelo.engine.json import ABSENT, Value
from pyvelo.engine.places import Layer
from pyvelo.engine.schema import Field, Object


def context_default(field: Field, layer: Layer | None) -> Value | None:
    found = field.annotation(LegacyContextDefault)
    if found is None or layer is None:
        return None
    if layer == "edge":
        return ABSENT if found.edge_absent else found.edge
    return ABSENT if found.profile_absent else found.profile


def flag_fields(obj: Object) -> tuple[Field, ...]:
    return tuple(f for f in obj.fields if f.annotation(LegacyOverrideFlag) is not None)


def is_edge_local(field: Field) -> bool:
    return field.annotation(LegacyEdgeLocal) is not None
