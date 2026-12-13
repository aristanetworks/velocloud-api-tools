import importlib
import pathlib
import pkgutil

import pytest
import pyvelo
from pydantic import ValidationError
from pyvelo.client.schemas.configuration import GenericConfigurationModule

GONE = (
    "pyvelo.engine",
    "pyvelo.config",
    "pyvelo.client.models.configuration",
    "pyvelo.client.engine_save",
    "pyvelo.client.plan_send",
    "pyvelo.client.hub_reads",
    "pyvelo.client.object_reads",
    "pyvelo.client.enterprise_reads",
    "pyvelo.client.edge_direct_sites",
    "pyvelo.resolvers.registry",
    "pyvelo.core.layers",
    "pyvelo.core.owned",
)
KEPT = sorted(m.name for m in pkgutil.walk_packages(pyvelo.__path__, "pyvelo."))


@pytest.mark.parametrize("name", GONE)
def test_layered_engine_module_is_gone(name: str) -> None:
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module(name)


@pytest.mark.parametrize("name", KEPT)
def test_kept_module_imports(name: str) -> None:
    importlib.import_module(name)


def test_no_kept_source_names_the_engine() -> None:
    root = pathlib.Path(pyvelo.__file__).parent
    hits = [
        p
        for p in root.rglob("*.py")
        if any(
            s in p.read_text()
            for s in (
                "pyvelo.engine",
                "pyvelo.config",
                "client.models.configuration",
                "ConfigPipeline",
                "configuration pipeline",
            )
        )
    ]
    assert hits == []


def test_module_data_must_be_an_object() -> None:
    row = {
        "id": 1,
        "name": "analyticsSettings",
        "type": "ENTERPRISE",
        "created": "2026-01-01T00:00:00Z",
        "modified": "2026-01-01T00:00:00Z",
        "description": None,
        "configurationId": 10,
        "enterpriseLogicalId": None,
        "schemaVersion": None,
        "version": "1",
        "metadata": None,
        "data": {},
    }
    assert GenericConfigurationModule.model_validate(row).data == {}
    with pytest.raises(ValidationError) as raised:
        _ = GenericConfigurationModule.model_validate({**row, "data": []})
    assert [e["loc"] for e in raised.value.errors()] == [("data",)]
