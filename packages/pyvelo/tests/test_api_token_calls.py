from datetime import timedelta
from typing import Final, get_args

import httpx2
import pytest
from pydantic import SecretStr
from pyvelo.client import VcoClient
from pyvelo.client.exceptions import (
    VcoOperationError,
    VcoReadOnlyError,
    VcoTokenOwnerError,
    is_dead_token,
)
from pyvelo.client.schemas.api_token import (
    ApiTokenId,
    ApiTokenValue,
    CreatedApiToken,
    CreateUserApiToken,
    RefreshApiToken,
)
from pyvelo.client.token_owner import token_details, token_owner
from pyvelo.testing import make_jsonrpc_response
from token_vco import CREATED, EXPIRED, LEVELS, REFRESHED, REVOKED, LevelName, TokenVco

from ._client_support import make_client
from ._type_support import JsonObject, JsonValue, parse_json_object

SECRET: Final = "invented-token-value"
MONTH_MS: Final = 2_592_000_000
OF_OPERATOR: Final[JsonObject] = {"name": "pyvelo", "lifetimeMs": MONTH_MS}
OF_USER: Final[JsonObject] = {**OF_OPERATOR, "enterpriseUserId": 7}
ANSWERS: Final[dict[str, JsonValue]] = {
    "createApiToken": {"id": 5, "rows": 1},
    "downloadApiToken": {"token": SECRET},
    "revokeApiToken": {"rows": 1},
    "refreshApiToken": {"token": SECRET},
}
SCOPES: Final = ["network", "enterpriseProxy", "enterprise"]


class Vco:
    def __init__(self) -> None:
        self.sent: list[tuple[JsonValue, JsonValue]] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        method = body["method"]
        assert isinstance(method, str)
        self.sent.append((method, body["params"]))
        answer = ANSWERS[method.partition("/")[2]]
        return httpx2.Response(200, json=make_jsonrpc_response(answer))


async def create(client: VcoClient, scope: str) -> CreatedApiToken:
    if scope == "network":
        return await client.network.create_network_api_token(
            name="pyvelo", lifetime_ms=MONTH_MS
        )
    of_user = CreateUserApiToken(
        name="pyvelo", lifetime_ms=MONTH_MS, enterprise_user_id=7
    )
    if scope == "enterpriseProxy":
        return await client.enterprise_proxy.create_enterprise_proxy_api_token.send(
            of_user
        )
    return await client.enterprise.create_enterprise_api_token.send(of_user)


async def download(client: VcoClient, scope: str) -> ApiTokenValue:
    request = ApiTokenId(id_=5)
    if scope == "network":
        return await client.network.download_network_api_token.send(request)
    if scope == "enterpriseProxy":
        return await client.enterprise_proxy.download_enterprise_proxy_api_token.send(
            request
        )
    return await client.enterprise.download_enterprise_api_token.send(request)


async def revoke(client: VcoClient, scope: str) -> int | None:
    request = ApiTokenId(id_=5)
    if scope == "network":
        answer = await client.network.revoke_network_api_token.send(request)
    elif scope == "enterpriseProxy":
        proxy = client.enterprise_proxy
        answer = await proxy.revoke_enterprise_proxy_api_token.send(request)
    else:
        answer = await client.enterprise.revoke_enterprise_api_token.send(request)
    return answer.rows


async def refresh(client: VcoClient, scope: str) -> ApiTokenValue:
    request = RefreshApiToken(api_token=SecretStr("invented-old-value"))
    if scope == "network":
        return await client.network.refresh_network_api_token.send(request)
    return await client.enterprise.refresh_enterprise_api_token.send(request)


@pytest.mark.parametrize("scope", SCOPES)
async def test_the_token_calls_send_what_the_vco_takes(scope: str) -> None:
    vco = Vco()
    client = make_client(vco, enterprise_id=1)
    assert (await create(client, scope)).id_ == 5
    assert (await download(client, scope)).token.get_secret_value() == SECRET
    assert await revoke(client, scope) == 1
    expected: list[tuple[JsonValue, JsonValue]] = [
        (
            f"{scope}/createApiToken",
            OF_OPERATOR if scope == "network" else OF_USER,
        ),
        (f"{scope}/downloadApiToken", {"id": 5}),
        (f"{scope}/revokeApiToken", {"id": 5}),
    ]
    if scope != "enterpriseProxy":
        assert (await refresh(client, scope)).token.get_secret_value() == SECRET
        expected.append(
            (f"{scope}/refreshApiToken", {"apiToken": "invented-old-value"})
        )
    assert vco.sent == expected


@pytest.mark.parametrize("scope", SCOPES)
async def test_a_read_only_client_refuses_them(scope: str) -> None:
    vco = Vco()
    client = make_client(vco, read_only=True)
    calls = [create, download, revoke]
    if scope != "enterpriseProxy":
        calls.append(refresh)
    for call in calls:
        with pytest.raises(VcoReadOnlyError, match=f"{scope}/"):
            _ = await call(client, scope)
    assert vco.sent == []


async def test_a_token_value_shows_in_no_repr() -> None:
    answer = await download(make_client(Vco()), "network")
    request = RefreshApiToken(api_token=SecretStr(SECRET))
    for model in (answer, request):
        assert SECRET not in f"{model!r} {model} {model.model_dump()}"


@pytest.mark.parametrize("level", get_args(LevelName.__value__))
async def test_token_details_give_the_id_and_the_lifetime(level: LevelName) -> None:
    vco = TokenVco()
    _ = vco.add_token(level, name="another")
    token = vco.add_token(level)
    client = make_client(vco, token=token.value)
    details = await token_details(client)
    assert details.token_id == token.id_
    assert (details.created, details.expires) == (CREATED, CREATED + timedelta(days=30))
    assert details.owner.username == LEVELS[level].username
    asked = len(vco.arrived)
    assert await token_owner(client) is details.owner
    assert len(vco.arrived) == asked


@pytest.mark.parametrize("missing", ["id", "created", "expiration"])
async def test_a_row_without_the_details_still_gives_the_owner(missing: str) -> None:
    vco = TokenVco()
    token = vco.add_token("operator")

    def without(request: httpx2.Request) -> httpx2.Response:
        response = vco(request)
        if parse_json_object(request.content)["method"] != "network/getApiTokens":
            return response
        row = {name: value for name, value in token.row.items() if name != missing}
        return httpx2.Response(200, json=make_jsonrpc_response([row]))

    client = make_client(without, token=token.value)
    with pytest.raises(VcoTokenOwnerError, match="no ID, creation or expiration"):
        _ = await token_details(client)
    assert (await token_owner(client)).user_id == LEVELS["operator"].user_id


@pytest.mark.parametrize(
    ("code", "text", "dead"),
    [
        *[(-32000, error.message, True) for error in (REFRESHED, REVOKED, EXPIRED)],
        (-32000, "tokenError [session expired or missing]", False),
        (-32000, "another error", False),
        (-32603, REVOKED.message, False),
        (None, REVOKED.message, False),
    ],
)
def test_a_dead_token_is_told_from_other_errors(
    code: int | None,
    text: str,
    dead: bool,  # noqa: FBT001  # a parameter pytest passes by name
) -> None:
    error = VcoOperationError("enterprise/getEnterprise", text, code=code)
    assert is_dead_token(error) is dead
