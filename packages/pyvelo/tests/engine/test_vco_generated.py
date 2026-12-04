import pytest
from pyvelo.client.models.configuration import ControlPlaneData, QosData
from pyvelo.engine.compose import compose, conflicts
from pyvelo.engine.document import read_document, target
from pyvelo.engine.draft import edit_one
from pyvelo.engine.export import named
from pyvelo.engine.json import Json
from pyvelo.engine.normalize import normalize
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import Context, DocumentError
from pyvelo.engine.schema import MODULE_ROOTS, VCO_GENERATED, WRITTEN_ROOTS, schema_of
from pyvelo.engine.views import view
from pyvelo.engine.writing import document

VCO_MODULES = sorted(VCO_GENERATED)
QOS = schema_of(QosData)
PROFILE = Scope("profile", "QOS")
GATEWAYS: Json = {
    "gatewaySelection": {"primary": "auto", "secondary": "auto", "mode": "dynamic"}
}


def test_the_written_modules_are_every_module_the_vco_does_not_generate() -> None:
    assert set(MODULE_ROOTS) > VCO_GENERATED
    assert set(WRITTEN_ROOTS) == set(MODULE_ROOTS) - VCO_GENERATED


def _refused(error: DocumentError, module: str) -> None:
    assert (error.rule, error.path, error.data) == (
        "vco_generated",
        Path(),
        {"module": module},
    )


@pytest.mark.parametrize("module", VCO_MODULES)
def test_a_document_for_a_generated_module_is_refused(module: str) -> None:
    root = schema_of(MODULE_ROOTS[module])
    ctx = Context(Scope("edge", module))
    with pytest.raises(DocumentError) as raised:
        read_document(root, {}, {}, ctx=ctx)
    _refused(raised.value, module)
    with pytest.raises(DocumentError) as raised:
        target(root, {}, {}, ctx=ctx)
    _refused(raised.value, module)


@pytest.mark.parametrize("module", VCO_MODULES)
def test_composing_documents_for_a_generated_module_is_refused(module: str) -> None:
    root = schema_of(MODULE_ROOTS[module])
    with pytest.raises(DocumentError) as raised:
        compose(root, {}, {})
    _refused(raised.value, module)
    with pytest.raises(DocumentError) as raised:
        conflicts(root, {}, {})
    _refused(raised.value, module)


@pytest.mark.parametrize("module", VCO_MODULES)
def test_writing_a_document_for_a_generated_module_is_refused(module: str) -> None:
    root = schema_of(MODULE_ROOTS[module])
    with pytest.raises(DocumentError) as raised:
        document(root, (), {}, Scope("edge", module))
    _refused(raised.value, module)


@pytest.mark.parametrize("module", VCO_MODULES)
def test_a_draft_of_a_generated_module_is_refused(module: str) -> None:
    with (
        pytest.raises(DocumentError) as raised,
        edit_one(MODULE_ROOTS[module], {}, layer="edge"),
    ):
        pass
    _refused(raised.value, module)


def test_a_generated_module_as_stored_still_reads_and_exports() -> None:
    root = schema_of(ControlPlaneData)
    scope = Scope("edge", "controlPlane")
    assert view(ControlPlaneData, GATEWAYS).gateway_selection.mode == "dynamic"
    assert named(root, GATEWAYS, scope) == {
        "gateway_selection": {"primary": "auto", "secondary": "auto", "mode": "dynamic"}
    }
    assert normalize(root, GATEWAYS, scope) == GATEWAYS


STORED_QOE: Json = {"qoe": {"eventTime": "1", "voice": {"latency": {"yellow": 1}}}}


def test_the_qoe_event_time_is_left_out_of_exports_and_comparisons() -> None:
    without: Json = {"qoe": {"voice": {"latency": {"yellow": 1}}}}
    assert named(QOS, STORED_QOE, PROFILE) == without
    assert normalize(QOS, STORED_QOE, PROFILE) == without


def test_a_document_restating_the_stored_qoe_event_time_is_accepted() -> None:
    doc: Json = {"qoe": {"eventTime": "1"}}
    assert target(QOS, doc, STORED_QOE, ctx=Context(PROFILE)) == STORED_QOE


def test_a_document_changing_the_qoe_event_time_is_refused() -> None:
    with pytest.raises(DocumentError) as raised:
        target(QOS, {"qoe": {"eventTime": "2"}}, STORED_QOE, ctx=Context(PROFILE))
    at = Path((FieldStep("qoe"), FieldStep("eventTime")))
    assert (raised.value.rule, raised.value.path) == ("server_owned", at)
