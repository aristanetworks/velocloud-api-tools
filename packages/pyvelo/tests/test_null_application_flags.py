from pydantic import MISSING
from pyvelo.client.models.enterprise.custom_app import CustomAppData
from pyvelo.client.schemas.configuration import ApplicationItem
from pyvelo.core import Tinyint

_APPLICATION = {
    "id": 7,
    "displayName": "Example App",
    "class": 1,
    "description": "",
    "knownIpPortMapping": {},
    "protocolPortMapping": {},
}
_CUSTOM = {
    "name": "example",
    "displayName": "Example",
    "class": 1,
    "description": "",
    "doNotSlowLearn": 0,
    "knownIpPortMapping": {},
    "protocolPortMapping": {},
    "FQDNMapping": {},
    "id": 7,
}


def test_catalog_application_with_null_dpi_flag_reads_as_zero() -> None:
    item = ApplicationItem.model_validate(_APPLICATION | {"mustNotPerformDpi": None})
    assert item.must_not_perform_dpi == Tinyint.ZERO


def test_catalog_application_keeps_a_set_or_absent_dpi_flag() -> None:
    assert ApplicationItem.model_validate(_APPLICATION).must_not_perform_dpi is MISSING
    item = ApplicationItem.model_validate(_APPLICATION | {"mustNotPerformDpi": 1})
    assert item.must_not_perform_dpi == Tinyint.ONE


def test_custom_application_with_null_dpi_flag_reads_as_zero() -> None:
    for wire, read in ((None, Tinyint.ZERO), (1, Tinyint.ONE)):
        data = CustomAppData.model_validate(_CUSTOM | {"mustNotPerformDpi": wire})
        assert data.must_not_perform_dpi == read
