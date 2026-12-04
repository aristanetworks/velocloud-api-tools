import pytest
from pyvelo.engine.diff import diff
from pyvelo.engine.document import Context, read_document
from pyvelo.engine.export import named
from pyvelo.engine.json import Json
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from segment_helpers import GLOBAL, descriptor

SHARED_ID = "6b6b6b6b-0000-4000-8000-000000000001"


def _neighbour(ip: str) -> dict[str, Json]:
    return {"neighborIp": ip, "neighborAS": "65000", "id": SHARED_ID}


def _stored(at: str) -> Json:
    neighbours: list[Json] = [_neighbour("10.0.0.1"), _neighbour("10.0.0.2")]
    bgp: dict[str, Json] = (
        {"neighbors": neighbours}
        if at == "v4"
        else {"v6Detail": {"neighbors": neighbours}}
    )
    return {"segments": [{"segment": descriptor(GLOBAL), "bgp": bgp}]}


@pytest.mark.parametrize("layer", ["edge", "profile"])
@pytest.mark.parametrize("at", ["v4", "v6"])
def test_neighbours_sharing_an_id_exported_and_applied_plan_nothing(
    layer: Layer, at: str
) -> None:
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    scope = Scope(layer, "deviceSettings")
    stored = _stored(at)
    exported = named(root, stored, scope)
    value = read_document(root, exported, stored, ctx=Context(scope)).value
    assert diff(root, stored, value, scope) == ()
