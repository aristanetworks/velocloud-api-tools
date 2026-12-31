import ipaddress
import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Literal
from unittest.mock import AsyncMock

import pytest
from pydantic import SecretBytes, SecretStr
from pyvelo.client import VcoClient, VcoHiddenSecretError
from pyvelo.client.models.enterprise.service_data import RadiusServer
from pyvelo.client.schemas.api_token import RefreshApiToken
from pyvelo.client.schemas.enterprise import InsertEnterpriseService
from pyvelo.client.websocket import VcoWebSocket
from pyvelo.core import PaginatedVcoModel, VcoModel

from ._client_support import make_client
from ._type_support import JsonObject, json_object, parse_json_object, recorder
from ._websocket_support import messages_after_token, mock_session

_SECRET = "s3cret"
_LOGICAL_ID = uuid.UUID("00000000-0000-0000-0000-000000000001")


class _Request(VcoModel):
    pre_shared_key: SecretStr


class _PagedRequest(PaginatedVcoModel):
    pre_shared_key: SecretStr


class _Row(VcoModel):
    pass


def _service(data: dict[str, object]) -> InsertEnterpriseService:
    return InsertEnterpriseService(type_="authentication", name="radius", data=data)


async def test_a_hidden_secret_in_a_service_is_refused_before_it_is_sent() -> None:
    sent: list[JsonObject] = []
    client = make_client(recorder(sent, {"id": 1, "rows": 1}))

    with pytest.raises(VcoHiddenSecretError) as caught:
        _ = await client.enterprise.insert_enterprise_service.send(
            _service({"primary": {"secret": SecretStr(_SECRET)}})
        )

    assert sent == []
    assert caught.value.method == "enterprise/insertEnterpriseService"
    assert caught.value.place == "params.data.primary.secret"
    assert str(caught.value) == (
        "enterprise/insertEnterpriseService was not sent: params.data.primary.secret "
        "holds asterisks in place of a secret; pass the secret's get_secret_value()"
    )
    assert _SECRET not in str(caught.value) + repr(caught.value)


@pytest.mark.parametrize("mode", ["python", "json"])
async def test_a_service_read_and_dumped_is_refused_as_the_data_of_a_new_one(
    mode: Literal["python", "json"],
) -> None:
    sent: list[JsonObject] = []
    client = make_client(recorder(sent, {"id": 1, "rows": 1}))
    server = RadiusServer.model_validate({"port": 1812, "secret": _SECRET})

    with pytest.raises(VcoHiddenSecretError) as caught:
        _ = await client.enterprise.insert_enterprise_service.send(
            _service(server.model_dump(mode=mode))
        )

    assert sent == []
    assert caught.value.place == "params.data.secret"


async def test_the_place_of_a_hidden_secret_in_a_list_has_its_position() -> None:
    sent: list[JsonObject] = []
    client = make_client(recorder(sent, {}))

    with pytest.raises(VcoHiddenSecretError) as caught:
        _ = await client.execute_vco_api(
            "/enterprise/insertEnterpriseService",
            {"data": {"servers": [{"secret": SecretStr(_SECRET)}]}},
        )

    assert sent == []
    assert caught.value.place == "params.data.servers[0].secret"


async def test_paged_and_list_requests_refuse_a_hidden_secret() -> None:
    sent: list[JsonObject] = []
    client = make_client(recorder(sent, []))
    secret = SecretStr(_SECRET)

    with pytest.raises(VcoHiddenSecretError) as paged:
        _ = await client.paged(
            "made/upPages", _PagedRequest(pre_shared_key=secret), _Row
        )
    with pytest.raises(VcoHiddenSecretError) as listed:
        _ = await client.portal_list(
            "made/upList", _Request(pre_shared_key=secret), _Row
        )

    assert sent == []
    assert (paged.value.method, listed.value.method) == ("made/upPages", "made/upList")
    assert paged.value.place == listed.value.place == "params.preSharedKey"


async def test_a_secret_that_writes_its_value_is_sent() -> None:
    sent: list[JsonObject] = []
    client = make_client(recorder(sent, {}))

    _ = await client.portal(
        "made/upRefresh", RefreshApiToken(api_token=SecretStr(_SECRET)), _Row
    )

    assert sent == [{"apiToken": _SECRET}]


@pytest.mark.parametrize(
    ("value", "arrived"),
    [
        ("*****", "*****"),
        ("a ********** b", "a ********** b"),
        ('"**********"', '"**********"'),
        (SecretStr(""), ""),
    ],
)
async def test_text_that_is_no_hidden_secret_is_sent(
    value: str | SecretStr, arrived: str
) -> None:
    sent: list[JsonObject] = []
    client = make_client(recorder(sent, {"id": 1, "rows": 1}))

    _ = await client.enterprise.insert_enterprise_service.send(
        _service({"description": value})
    )

    assert [json_object(params["data"]) for params in sent] == [
        {"description": arrived}
    ]


@asynccontextmanager
async def _diagnostics() -> AsyncGenerator[tuple[VcoWebSocket, AsyncMock]]:
    socket = AsyncMock()
    socket.receive_text.side_effect = messages_after_token()

    async def session(_url: str) -> AsyncGenerator[AsyncMock]:
        yield socket

    with mock_session(session):
        async with (
            VcoClient("vco.example.net", "test-token") as client,
            client.websocket() as ws,
        ):
            yield ws, socket


def _sent_parameters(socket: AsyncMock) -> JsonObject:
    socket.send_text.assert_awaited_once()
    message = parse_json_object(socket.send_text.await_args.args[0])
    return json_object(json_object(message["data"])["parameters"])


@pytest.mark.parametrize(
    "hidden",
    [
        SecretStr(_SECRET),
        SecretBytes(_SECRET.encode()),
        {SecretStr(_SECRET)},
        _Request(pre_shared_key=SecretStr(_SECRET)),
    ],
    ids=["text", "bytes", "set", "model"],
)
async def test_a_diagnostic_with_a_hidden_secret_is_refused_and_can_be_sent_again(
    hidden: object,
) -> None:
    async with _diagnostics() as (ws, socket):
        with pytest.raises(VcoHiddenSecretError) as caught:
            _ = await ws.submit_diagnostic(
                _LOGICAL_ID,
                "PING",
                {"key": hidden},  # pyright: ignore[reportArgumentType] (a caller that does not check types)
            )
        socket.send_text.assert_not_awaited()
        _ = await ws.submit_diagnostic(_LOGICAL_ID, "PING", {"key": _SECRET})

    assert caught.value.method == "remoteDiagnostics/runDiagnostics"
    assert caught.value.place == "data.parameters.key"
    assert _sent_parameters(socket) == {"key": _SECRET}


async def test_a_diagnostic_writes_ids_and_addresses_as_text() -> None:
    address = ipaddress.ip_address("192.0.2.1")
    async with _diagnostics() as (ws, socket):
        _ = await ws.submit_diagnostic(
            _LOGICAL_ID,
            "PING",
            {"id": _LOGICAL_ID, "address": address},  # pyright: ignore[reportArgumentType] (a caller that does not check types)
        )

    assert _sent_parameters(socket) == {
        "id": str(_LOGICAL_ID),
        "address": "192.0.2.1",
    }
