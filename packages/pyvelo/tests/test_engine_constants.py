import pytest
from pyvelo.client.derived_refs import APPEND_ONLY_REF_NAMES
from pyvelo.client.models.configuration.ref_owners import declared_ref_names
from pyvelo.core import ConfigContext
from pyvelo.core.identity import SERVICE_TYPES
from pyvelo.engine import contracts, derive
from pyvelo.engine.schema import ENGINE_REF_ROWS, MODULE_ROOTS, schema_of

ENGINE_ONLY = frozenset(row.name for row in ENGINE_REF_ROWS.values())


def test_the_append_only_names_are_todays() -> None:
    assert contracts.APPEND_ONLY_REF_NAMES == APPEND_ONLY_REF_NAMES


def test_the_service_types_are_todays() -> None:
    assert dict(derive.SERVICE_TYPES) == dict(SERVICE_TYPES)


@pytest.mark.parametrize("level", list(ConfigContext))
@pytest.mark.parametrize("module", list(MODULE_ROOTS))
def test_the_ref_names_are_todays(module: str, level: ConfigContext) -> None:
    cls = MODULE_ROOTS[module]
    found = derive.client_refs(schema_of(cls), level.value)
    assert found - ENGINE_ONLY == declared_ref_names(cls, level) - APPEND_ONLY_REF_NAMES


def test_the_names_only_the_engine_derives_are_the_qos_route_rows() -> None:
    assert {"deviceSettings:dataCenter", "deviceSettings:vpn:dataCenter"} == ENGINE_ONLY
    assert derive.client_refs(schema_of(MODULE_ROOTS["QOS"])) >= ENGINE_ONLY
