from collections.abc import Awaitable, Callable
from typing import NamedTuple

import httpx2
import pytest
from pydantic import MISSING, BaseModel
from pyvelo.client import VcoClient
from pyvelo.client.exceptions import VcoReadOnlyError
from pyvelo.client.method_classes import READ_METHODS, WRITE_METHODS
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
from pyvelo.testing import make_jsonrpc_response

from ._client_support import make_client
from ._type_support import JsonObject, parse_json_object

type Write = Callable[[VcoClient, int | MISSING], Awaitable[BaseModel]]


class WriteCase(NamedTuple):
    method: str
    write: Write
    params: JsonObject


WRITES: list[WriteCase] = [
    WriteCase(
        "edge/setSecureDeviceSecretsOption",
        lambda c, enterprise_id: c.edge.set_secure_device_secrets_option.send(
            SetSecureDeviceSecretsOption(
                edge_id=7, value=False, enterprise_id=enterprise_id
            )
        ),
        {"edgeId": 7, "value": False, "enterpriseId": 1},
    ),
    WriteCase(
        "edge/setEdgeEnterpriseConfiguration",
        lambda c, enterprise_id: c.edge.set_edge_enterprise_configuration.send(
            SetEdgeEnterpriseConfiguration(
                edge_id=7, configuration_id=11, enterprise_id=enterprise_id
            )
        ),
        {"edgeId": 7, "configurationId": 11, "enterpriseId": 1},
    ),
    WriteCase(
        "configuration/updateConfiguration",
        lambda c, enterprise_id: c.configuration.update_configuration.send(
            UpdateConfiguration(
                id_=11,
                enterprise_id=enterprise_id,
                update=ConfigurationUpdate(name="ut1-spoke-x"),
            )
        ),
        {"id": 11, "enterpriseId": 1, "_update": {"name": "ut1-spoke-x"}},
    ),
    WriteCase(
        "edge/updateEdgeAttributes",
        lambda c, enterprise_id: c.edge.update_edge_attributes.send(
            UpdateEdgeAttributes(
                id_=7,
                enterprise_id=enterprise_id,
                update=EdgeAttributesUpdate(name="ut1-core-1"),
            )
        ),
        {"id": 7, "enterpriseId": 1, "_update": {"name": "ut1-core-1"}},
    ),
]
IDS = [case.method for case in WRITES]


def _capture(sent: list[JsonObject]) -> Callable[[httpx2.Request], httpx2.Response]:
    def handle(request: httpx2.Request) -> httpx2.Response:
        sent.append(parse_json_object(request.content))
        return httpx2.Response(200, json=make_jsonrpc_response({}))

    return handle


@pytest.mark.parametrize("case", WRITES, ids=IDS)
@pytest.mark.parametrize(
    ("client_default", "enterprise_id"),
    [(None, 1), (1, MISSING)],
    ids=["stated enterprise", "default enterprise"],
)
async def test_each_write_sends_its_method_and_params(
    case: WriteCase, client_default: int | None, enterprise_id: int | MISSING
) -> None:
    sent: list[JsonObject] = []
    client = make_client(_capture(sent), enterprise_id=client_default)
    _ = await case.write(client, enterprise_id)
    assert [(body["method"], body["params"]) for body in sent] == [
        (case.method, case.params)
    ]


@pytest.mark.parametrize("case", WRITES, ids=IDS)
async def test_a_read_only_client_refuses_each_write_before_sending(
    case: WriteCase,
) -> None:
    sent: list[JsonObject] = []
    client = make_client(_capture(sent), read_only=True)
    with pytest.raises(VcoReadOnlyError, match=case.method):
        _ = await case.write(client, 1)
    assert sent == []
    assert case.method in WRITE_METHODS
    assert case.method not in READ_METHODS
