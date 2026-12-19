import asyncio
import base64
import json
from collections.abc import Callable
from dataclasses import asdict, replace
from typing import final

import httpx2
import pytest
from pyvelo.client.exceptions import VcoError, VcoTokenOwnerError
from pyvelo.client.schemas.api_token import (
    EnterpriseOwner,
    MspOwner,
    OperatorOwner,
    TokenOwner,
)
from pyvelo.testing import (
    MockVcoClientFactory,
    RpcError,
    make_error_response,
    make_jsonrpc_response,
)

from ._type_support import JsonObject, JsonValue, parse_json_object

TOKEN_UUID = "00000000-0000-0000-0000-00000000aaaa"
OTHER_UUID = "00000000-0000-0000-0000-00000000bbbb"
SCOPES = ["network", "enterpriseProxy", "enterprise"]


def _jwt(claims: JsonObject) -> str:
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=")
    return f"e30.{payload.decode()}.signature"


TOKEN = _jwt({"tokenUuid": TOKEN_UUID})

ENTERPRISE_ROW: JsonObject = {
    "tokenUuid": TOKEN_UUID,
    "createdForEnterpriseUserId": 7,
    "enterpriseId": 11,
    "networkId": 1,
}
MSP_ROW: JsonObject = {
    "tokenUuid": TOKEN_UUID,
    "createdForEnterpriseUserId": 8,
    "enterpriseProxyId": 22,
    "networkId": 1,
}
OPERATOR_ROW: JsonObject = {
    "tokenUuid": TOKEN_UUID,
    "createdForOperatorUserId": 9,
    "networkId": 1,
}


def _user(user_id: int) -> JsonObject:
    return {
        "id": user_id,
        "username": "pat@example.invalid",
        "email": "pat@example.invalid",
        "firstName": "Pat",
        "lastName": "Example",
        "roleId": 3,
        "roleName": "Test Admin",
        "password": "not-a-real-hash",
        "salt": "not-a-real-salt",
    }


@final
class _ScriptedVco:
    def __init__(self, answers: dict[str, JsonValue | RpcError]) -> None:
        self.answers: dict[str, JsonValue | RpcError] = answers
        self.calls: list[tuple[str, JsonObject]] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        method = body.get("method")
        params = body.get("params")
        if not isinstance(method, str) or not isinstance(params, dict):
            raise TypeError("JSON-RPC request was missing method or params")
        self.calls.append((method, params))
        answer = self.answers[method]
        if isinstance(answer, RpcError):
            return httpx2.Response(200, json=make_error_response(answer))
        return httpx2.Response(200, json=make_jsonrpc_response(answer))

    @property
    def methods(self) -> list[str]:
        return [method for method, _ in self.calls]


def _answers(
    rows: dict[str, list[JsonObject]], **others: JsonValue | RpcError
) -> dict[str, JsonValue | RpcError]:
    answers: dict[str, JsonValue | RpcError] = {
        f"{scope}/getApiTokens": list(rows.get(scope, [])) for scope in SCOPES
    }
    answers.update(others)
    return answers


_BASE_OWNER = OperatorOwner(
    user_id=0,
    username="pat@example.invalid",
    email="pat@example.invalid",
    first_name="Pat",
    last_name="Example",
    role_id=3,
    role_name="Test Admin",
    network_id=1,
)


def _owner(
    owner_type: Callable[..., TokenOwner], user_id: int, **scope: int
) -> TokenOwner:
    fields = asdict(replace(_BASE_OWNER, user_id=user_id))
    del fields["user_type"]
    return owner_type(**fields, **scope)


@pytest.mark.parametrize(
    ("scope", "row", "read", "expected"),
    [
        (
            "enterprise",
            ENTERPRISE_ROW,
            "enterpriseUser/getEnterpriseUser",
            _owner(EnterpriseOwner, 7, enterprise_id=11),
        ),
        (
            "enterpriseProxy",
            MSP_ROW,
            "enterpriseProxy/getEnterpriseProxyUser",
            _owner(MspOwner, 8, enterprise_proxy_id=22),
        ),
        (
            "network",
            OPERATOR_ROW,
            "operatorUser/getOperatorUser",
            _owner(OperatorOwner, 9),
        ),
    ],
)
async def test_the_owner_is_read_by_the_scope_of_the_token_row(
    mock_vco_client: MockVcoClientFactory,
    scope: str,
    row: JsonObject,
    read: str,
    expected: TokenOwner,
) -> None:
    fake = _ScriptedVco(_answers({scope: [{**row, "tokenUuid": OTHER_UUID}, row]}))
    fake.answers[read] = _user(expected.user_id)
    client = await mock_vco_client(fake, token=TOKEN)
    assert await client.token_owner() == expected
    expected_scopes = SCOPES[: SCOPES.index(scope) + 1]
    assert fake.calls == [
        *[(f"{s}/getApiTokens", {}) for s in expected_scopes],
        (read, {"id": expected.user_id}),
    ]


async def test_a_scope_that_refuses_is_skipped(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    fake = _ScriptedVco(
        _answers(
            {"enterprise": [ENTERPRISE_ROW]},
            **{
                "network/getApiTokens": RpcError(-32600, "not allowed"),
                "enterpriseProxy/getApiTokens": RpcError(-32600, "not allowed"),
                "enterpriseUser/getEnterpriseUser": _user(7),
            },
        )
    )
    client = await mock_vco_client(fake, token=TOKEN)
    assert (await client.token_owner()).user_id == 7


async def test_no_scope_holding_the_row_fails_with_the_refusals(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    fake = _ScriptedVco(
        _answers(
            {"enterprise": [{**ENTERPRISE_ROW, "tokenUuid": OTHER_UUID}]},
            **{"network/getApiTokens": RpcError(-32600, "network not allowed")},
        )
    )
    client = await mock_vco_client(fake, token=TOKEN)
    with pytest.raises(VcoTokenOwnerError, match=r"network: network not allowed"):
        _ = await client.token_owner()
    assert fake.methods[-1] == "enterprise/getApiTokens"


@pytest.mark.parametrize(
    "row",
    [
        {"tokenUuid": TOKEN_UUID, "networkId": 1},
        {"tokenUuid": TOKEN_UUID, "networkId": 1, "createdForEnterpriseUserId": 7},
    ],
)
async def test_a_row_with_no_recognized_user_fails(
    mock_vco_client: MockVcoClientFactory, row: JsonObject
) -> None:
    fake = _ScriptedVco(_answers({"enterprise": [row]}))
    client = await mock_vco_client(fake, token=TOKEN)
    with pytest.raises(VcoTokenOwnerError, match="no operator, MSP or enterprise"):
        _ = await client.token_owner()
    assert not any("User" in method for method in fake.methods)


async def test_a_user_read_with_another_id_fails(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    fake = _ScriptedVco(
        _answers(
            {"enterprise": [ENTERPRISE_ROW]},
            **{"enterpriseUser/getEnterpriseUser": _user(99)},
        )
    )
    client = await mock_vco_client(fake, token=TOKEN)
    with pytest.raises(VcoTokenOwnerError, match="another user"):
        _ = await client.token_owner()


@pytest.mark.parametrize(
    "token",
    [
        "test-token",
        "a.b.c",
        _jwt({"other": "x"}),
        _jwt({"tokenUuid": 5}),
        _jwt({"tokenUuid": "not-a-uuid"}),
    ],
)
async def test_a_token_without_the_claim_fails_before_any_call(
    mock_vco_client: MockVcoClientFactory, token: str
) -> None:
    fake = _ScriptedVco(_answers({}))
    client = await mock_vco_client(fake, token=token)
    with pytest.raises(VcoTokenOwnerError, match="tokenUuid"):
        _ = await client.token_owner()
    assert fake.calls == []


async def test_calls_and_concurrent_calls_make_one_lookup(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    fake = _ScriptedVco(
        _answers(
            {"enterprise": [ENTERPRISE_ROW]},
            **{"enterpriseUser/getEnterpriseUser": _user(7)},
        )
    )
    client = await mock_vco_client(fake, token=TOKEN)
    first, second = await asyncio.gather(client.token_owner(), client.token_owner())
    third = await client.token_owner()
    assert first is second is third
    assert len(fake.calls) == 4


async def test_a_failed_lookup_is_not_cached(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    fake = _ScriptedVco(_answers({}))
    client = await mock_vco_client(fake, token=TOKEN)
    with pytest.raises(VcoTokenOwnerError):
        _ = await client.token_owner()
    fake.answers.update(
        _answers(
            {"enterprise": [ENTERPRISE_ROW]},
            **{"enterpriseUser/getEnterpriseUser": _user(7)},
        )
    )
    assert (await client.token_owner()).user_id == 7


async def test_a_matched_row_without_a_network_fails(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    row = {k: v for k, v in ENTERPRISE_ROW.items() if k != "networkId"}
    fake = _ScriptedVco(
        _answers(
            {"enterprise": [row]}, **{"enterpriseUser/getEnterpriseUser": _user(7)}
        )
    )
    client = await mock_vco_client(fake, token=TOKEN)
    with pytest.raises(VcoTokenOwnerError, match="no network"):
        _ = await client.token_owner()


async def test_an_error_that_is_not_a_refusal_is_not_skipped(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    def broken(_request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json=make_jsonrpc_response(result=None))

    client = await mock_vco_client(broken, token=TOKEN)
    with pytest.raises(VcoError) as caught:
        _ = await client.token_owner()
    assert not isinstance(caught.value, VcoTokenOwnerError)
