import asyncio
import base64
import json
from collections.abc import Callable, Mapping
from dataclasses import asdict, replace
from typing import Final, final

import httpx2
import pytest
from manage_testing import RpcError
from pyvelo.client.exceptions import VcoTokenFormatError, VcoTokenOwnerError
from pyvelo.client.schemas.api_token import (
    EnterpriseOwner,
    MspOwner,
    OperatorOwner,
    TokenOwner,
)
from pyvelo.client.token_owner import token_details, token_owner
from pyvelo.core.errors import VcoError
from pyvelo.testing import make_jsonrpc_response

from ._client_support import make_client, whole_or_of_enterprise_1
from ._type_support import JsonObject, JsonValue, parse_json_object

TOKEN_UUID: Final = "00000000-0000-0000-0000-00000000aaaa"
OTHER_UUID: Final = "00000000-0000-0000-0000-00000000bbbb"
SCOPES: Final = ["network", "enterpriseProxy", "enterprise"]


def _jwt_with(claims: Mapping[str, JsonValue]) -> str:
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=")
    return f"e30.{payload.decode()}.signature"


TOKEN: Final = _jwt_with({"tokenUuid": TOKEN_UUID})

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
            error = {"code": answer.code, "message": answer.message}
            return httpx2.Response(200, json=make_jsonrpc_response(error=error))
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


def _enterprise_answers() -> dict[str, JsonValue | RpcError]:
    return _answers(
        {"enterprise": [ENTERPRISE_ROW]},
        **{"enterpriseUser/getEnterpriseUser": _user(7)},
    )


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
@pytest.mark.parametrize(
    ("of_one_enterprise", "read_only"),
    [(False, False), (True, False), (True, True)],
)
async def test_the_owner_is_read_by_scope_never_with_the_clients_enterprise(  # noqa: PLR0913 (one argument per case value)
    scope: str,
    row: JsonObject,
    read: str,
    expected: TokenOwner,
    *,
    of_one_enterprise: bool,
    read_only: bool,
) -> None:
    fake = _ScriptedVco(_answers({scope: [{**row, "tokenUuid": OTHER_UUID}, row]}))
    fake.answers[read] = _user(expected.user_id)
    whole = make_client(fake, token=TOKEN, read_only=read_only)
    client = whole_or_of_enterprise_1(whole, of_one_enterprise=of_one_enterprise)
    assert await token_owner(client) == expected
    expected_scopes = SCOPES[: SCOPES.index(scope) + 1]
    assert fake.calls == [
        *[(f"{s}/getApiTokens", {}) for s in expected_scopes],
        (read, {"id": expected.user_id}),
    ]


async def test_a_scope_that_refuses_is_skipped() -> None:
    answers = _enterprise_answers()
    answers["network/getApiTokens"] = RpcError(-32600, "not allowed")
    answers["enterpriseProxy/getApiTokens"] = RpcError(-32600, "not allowed")
    assert (
        await token_owner(make_client(_ScriptedVco(answers), token=TOKEN))
    ).user_id == 7


async def test_no_scope_holding_the_row_fails_with_the_refusals() -> None:
    fake = _ScriptedVco(
        _answers(
            {"enterprise": [{**ENTERPRISE_ROW, "tokenUuid": OTHER_UUID}]},
            **{"network/getApiTokens": RpcError(-32600, "network not allowed")},
        )
    )
    with pytest.raises(VcoTokenOwnerError, match=r"network: network not allowed"):
        _ = await token_owner(make_client(fake, token=TOKEN))
    assert fake.methods[-1] == "enterprise/getApiTokens"


@pytest.mark.parametrize(
    "row",
    [
        {"tokenUuid": TOKEN_UUID, "networkId": 1},
        {"tokenUuid": TOKEN_UUID, "networkId": 1, "createdForEnterpriseUserId": 7},
    ],
)
async def test_a_row_with_no_recognized_user_fails(row: JsonObject) -> None:
    fake = _ScriptedVco(_answers({"enterprise": [row]}))
    with pytest.raises(VcoTokenOwnerError, match="no operator, MSP or enterprise"):
        _ = await token_owner(make_client(fake, token=TOKEN))
    assert not any("User" in method for method in fake.methods)


async def test_a_user_read_with_another_id_fails() -> None:
    answers = _enterprise_answers()
    answers["enterpriseUser/getEnterpriseUser"] = _user(99)
    with pytest.raises(VcoTokenOwnerError, match="another user"):
        _ = await token_owner(make_client(_ScriptedVco(answers), token=TOKEN))


@pytest.mark.parametrize(
    "token",
    [
        "test-token",
        "a.b.c",
        _jwt_with({"other": "x"}),
        _jwt_with({"tokenUuid": 5}),
        _jwt_with({"tokenUuid": "not-a-uuid"}),
    ],
)
async def test_a_token_without_the_claim_fails_before_any_call(token: str) -> None:
    fake = _ScriptedVco(_answers({}))
    with pytest.raises(VcoTokenFormatError, match="tokenUuid"):
        _ = await token_owner(make_client(fake, token=token))
    assert fake.calls == []


async def test_calls_and_concurrent_calls_make_one_lookup() -> None:
    fake = _ScriptedVco(_enterprise_answers())
    client = make_client(fake, token=TOKEN)
    first, second = await asyncio.gather(token_owner(client), token_owner(client))
    third = await token_owner(client)
    assert first is second is third
    assert len(fake.calls) == 4


async def test_each_client_has_its_own_lookup() -> None:
    fake = _ScriptedVco(_enterprise_answers())
    _ = await token_owner(make_client(fake, token=TOKEN))
    _ = await token_owner(make_client(fake, token=TOKEN))
    assert len(fake.calls) == 8


async def test_two_customers_ask_for_the_token_s_owner_once() -> None:
    fake = _ScriptedVco(_enterprise_answers())
    row: JsonObject = {
        **ENTERPRISE_ROW,
        "id": 5,
        "created": "2026-01-01T00:00:00.000Z",
        "expiration": "2027-01-01T00:00:00.000Z",
    }
    fake.answers["enterprise/getApiTokens"] = [row]
    client = make_client(fake, token=TOKEN)
    acme, other = client.for_enterprise(7), client.for_enterprise(8)
    owner = await token_owner(acme)
    assert await token_owner(other) == owner
    assert await token_owner(client) == owner
    assert (await token_details(other)).owner == owner
    assert fake.methods == [
        *(f"{scope}/getApiTokens" for scope in SCOPES),
        "enterpriseUser/getEnterpriseUser",
    ]
    assert not any("enterpriseId" in params for _, params in fake.calls)


async def test_a_failed_lookup_is_not_cached() -> None:
    fake = _ScriptedVco(_answers({}))
    client = make_client(fake, token=TOKEN)
    with pytest.raises(VcoTokenOwnerError):
        _ = await token_owner(client)
    fake.answers.update(_enterprise_answers())
    assert (await token_owner(client)).user_id == 7


async def test_a_matched_row_without_a_network_fails() -> None:
    row = {k: v for k, v in ENTERPRISE_ROW.items() if k != "networkId"}
    fake = _ScriptedVco(
        _answers(
            {"enterprise": [row]}, **{"enterpriseUser/getEnterpriseUser": _user(7)}
        )
    )
    with pytest.raises(VcoTokenOwnerError, match="no network"):
        _ = await token_owner(make_client(fake, token=TOKEN))


async def test_an_error_that_is_not_a_refusal_is_not_skipped() -> None:
    def broken(_request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json=make_jsonrpc_response(result=None))

    with pytest.raises(VcoError) as caught:
        _ = await token_owner(make_client(broken, token=TOKEN))
    assert not isinstance(caught.value, VcoTokenOwnerError)
