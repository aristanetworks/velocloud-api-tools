import pytest
import ui_bases
from pyvelo.engine.diff import diff
from pyvelo.engine.document import Context, read_document
from pyvelo.engine.export import named
from pyvelo.engine.json import Json
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from segment_helpers import GLOBAL, descriptor

from .document_support import profile_for

SHARED_ID = "6b6b6b6b-0000-4000-8000-000000000001"


def _neighbour(ip: str) -> dict[str, Json]:
    return {"neighborIp": ip, "neighborAS": "65000", "id": SHARED_ID}


def _stored(at: str, layer: Layer) -> Json:
    neighbours: list[Json] = [_neighbour("10.0.0.1"), _neighbour("10.0.0.2")]
    entry = ui_bases.ui_segment_entry("deviceSettings", descriptor(GLOBAL), layer=layer)
    bgp = ui_bases.ui_segment_entry("deviceSettings", descriptor(GLOBAL))["bgp"]
    if at == "v4":
        bgp["neighbors"] = neighbours
    else:
        bgp["v6Detail"]["neighbors"] = neighbours
    entry["bgp"] = bgp
    return ui_bases.ui_module("deviceSettings", [entry], layer=layer)


@pytest.mark.parametrize("layer", ["edge", "profile"])
@pytest.mark.parametrize("at", ["v4", "v6"])
def test_neighbours_sharing_an_id_exported_and_applied_plan_nothing(
    layer: Layer, at: str
) -> None:
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    scope = Scope(layer, "deviceSettings")
    stored = _stored(at, layer)
    ctx = Context(scope, profile=profile_for(scope))
    exported = named(root, stored, scope, profile=ctx.profile)
    value = read_document(root, exported, stored, ctx=ctx).value
    assert diff(root, stored, value, scope) == ()
