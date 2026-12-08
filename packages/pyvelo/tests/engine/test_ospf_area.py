import pytest
import ui_bases
from pyvelo.engine.document import Context, plan_edits, read_document
from pyvelo.engine.json import Json
from pyvelo.engine.paths import EntryStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import MODULE_ROOTS, schema_of

DEVICE = schema_of(MODULE_ROOTS["deviceSettings"])
EDGE = Scope("edge", "deviceSettings")
ROUTED_AREA = Path(
    (
        FieldStep("routedInterfaces"),
        ItemStep("GE3"),
        FieldStep("ospf"),
        FieldStep("area"),
    )
)


def _stored(*area: int) -> Json:
    data = ui_bases.ui_module("deviceSettings", layer="edge")
    for row in data["routedInterfaces"]:
        if row["name"] == "GE3":
            row["ospf"] = {**row["ospf"], "enabled": True, "area": list(area)}
    return data


def _routed(ospf: Json) -> Json:
    return {"routed_interfaces": {"GE3": {"ospf": ospf}}}


def _refusal(document: Json, stored: Json) -> DocumentError:
    with pytest.raises(DocumentError) as raised:
        _ = read_document(DEVICE, document, stored, ctx=Context(EDGE))
    return raised.value


@pytest.mark.parametrize(
    "document",
    [
        _routed({"area": [1, 2]}),
        _routed({"_exact": {"enabled": True, "area": [1, 2]}}),
        {"routed_interfaces": [{"name": "GE3", "ospf": {"area": [1, 2]}}]},
    ],
)
def test_a_routed_interface_stating_two_areas_is_refused(document: Json) -> None:
    error = _refusal(document, _stored(1))
    assert (error.rule, error.path) == ("invalid", ROUTED_AREA)
    assert error.data == {"type": "too_long", "max_length": 1}


def test_a_loopback_stating_two_areas_is_refused() -> None:
    document: Json = {
        "loopback_interfaces": {
            "LO1": {"cidr_ip": "10.0.0.1", "ospf": {"area": [1, 2]}}
        }
    }
    error = _refusal(document, ui_bases.ui_module("deviceSettings", layer="edge"))
    assert error.rule == "invalid"
    assert error.path == Path(
        (
            FieldStep("loopbackInterfaces"),
            EntryStep("LO1"),
            FieldStep("ospf"),
            FieldStep("area"),
        )
    )
    assert error.data == {"type": "too_long", "max_length": 1}


def test_one_area_is_read() -> None:
    stored = _stored(1)
    reading = read_document(DEVICE, _routed({"area": [2]}), stored, ctx=Context(EDGE))
    assert plan_edits(DEVICE, stored, reading, EDGE) != ()


@pytest.mark.parametrize(
    "document",
    [
        _routed({"enabled": False}),
        _routed({"area": [1, 2]}),
        {"routed_interfaces": {"GE3": {"description": "uplink"}}},
    ],
)
def test_two_stored_areas_are_read_as_stored(document: Json) -> None:
    stored = _stored(1, 2)
    reading = read_document(DEVICE, document, stored, ctx=Context(EDGE))
    edits = plan_edits(DEVICE, stored, reading, EDGE)
    assert all(
        edit.path.steps[: len(ROUTED_AREA.steps)] != ROUTED_AREA.steps for edit in edits
    )


def test_two_stored_areas_may_be_replaced_by_one() -> None:
    stored = _stored(1, 2)
    reading = read_document(DEVICE, _routed({"area": [3]}), stored, ctx=Context(EDGE))
    assert plan_edits(DEVICE, stored, reading, EDGE) != ()
