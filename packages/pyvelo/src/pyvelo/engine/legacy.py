# pyright: reportImportCycles=false
from pyvelo.engine.annotations import LegacyContextDefault
from pyvelo.engine.json import ABSENT, Value
from pyvelo.engine.places import Layer
from pyvelo.engine.schema import Field


def context_default(field: Field, layer: Layer | None) -> Value | None:
    found = field.annotation(LegacyContextDefault)
    if found is None or layer is None:
        return None
    if layer == "edge":
        return ABSENT if found.edge_absent else found.edge
    return ABSENT if found.profile_absent else found.profile
