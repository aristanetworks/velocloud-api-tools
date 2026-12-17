from typing import Any

import httpx2
from pyvelo.client.method_classes import WRITE_METHODS, is_read
from pyvelo.client.schemas.configuration import (
    ConfigurationUpdate,
    UpdateConfiguration,
)
from pyvelo.client.schemas.edge import (
    EdgeAttributesUpdate,
    SetEdgeEnterpriseConfiguration,
    SetSecureDeviceSecretsOption,
    UpdateEdgeAttributes,
)
from pyvelo.testing import MockVcoClientFactory

from ._type_support import parse_json_object

SECRETS = "edge/setSecureDeviceSecretsOption"
PROFILE = "edge/setEdgeEnterpriseConfiguration"
RENAME_PROFILE = "configuration/updateConfiguration"
RENAME_EDGE = "edge/updateEdgeAttributes"


def capture(sent: list[dict[str, Any]]) -> Any:
    def handle(request: httpx2.Request) -> httpx2.Response:
        sent.append(parse_json_object(request.content))
        return httpx2.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {}})

    return handle


async def test_set_secure_device_secrets_option_sends_edge_and_value(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[dict[str, Any]] = []
    client = await mock_vco_client(capture(sent))
    await client.set_secure_device_secrets_option(
        SetSecureDeviceSecretsOption(edge_id=7, value=False, enterprise_id=1)
    )
    assert sent[0]["method"] == SECRETS
    assert sent[0]["params"] == {"edgeId": 7, "value": False, "enterpriseId": 1}


async def test_set_edge_enterprise_configuration_sends_edge_and_profile(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[dict[str, Any]] = []
    client = await mock_vco_client(capture(sent))
    await client.set_edge_enterprise_configuration(
        SetEdgeEnterpriseConfiguration(edge_id=7, configuration_id=11, enterprise_id=1)
    )
    assert sent[0]["method"] == PROFILE
    assert sent[0]["params"] == {
        "edgeId": 7,
        "configurationId": 11,
        "enterpriseId": 1,
    }


async def test_update_configuration_sends_the_name_under_update(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[dict[str, Any]] = []
    client = await mock_vco_client(capture(sent))
    await client.update_configuration(
        UpdateConfiguration(
            id_=11, enterprise_id=1, update=ConfigurationUpdate(name="ut1-spoke-x")
        )
    )
    assert sent[0]["method"] == RENAME_PROFILE
    assert sent[0]["params"] == {
        "id": 11,
        "enterpriseId": 1,
        "_update": {"name": "ut1-spoke-x"},
    }


async def test_update_edge_attributes_sends_the_name_under_update(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[dict[str, Any]] = []
    client = await mock_vco_client(capture(sent))
    await client.update_edge_attributes(
        UpdateEdgeAttributes(
            id_=7, enterprise_id=1, update=EdgeAttributesUpdate(name="ut1-core-1")
        )
    )
    assert sent[0]["method"] == RENAME_EDGE
    assert sent[0]["params"] == {
        "id": 7,
        "enterpriseId": 1,
        "_update": {"name": "ut1-core-1"},
    }


def test_the_new_calls_are_writes() -> None:
    for method in (SECRETS, PROFILE, RENAME_PROFILE, RENAME_EDGE):
        assert not is_read(method)
        assert method in WRITE_METHODS
