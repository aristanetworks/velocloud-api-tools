from typing import Any

import httpx2
from pyvelo.client.method_classes import WRITE_METHODS, is_read
from pyvelo.client.schemas.edge import (
    SetEdgeEnterpriseConfiguration,
    SetSecureDeviceSecretsOption,
)

from ._type_support import MockVcoClientFactory, parse_json_object

SECRETS = "edge/setSecureDeviceSecretsOption"
PROFILE = "edge/setEdgeEnterpriseConfiguration"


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


def test_the_new_calls_are_writes() -> None:
    for method in (SECRETS, PROFILE):
        assert not is_read(method)
        assert method in WRITE_METHODS
