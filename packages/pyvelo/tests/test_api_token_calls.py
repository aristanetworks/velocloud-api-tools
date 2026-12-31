from collections.abc import Awaitable, Callable, Mapping
from datetime import timedelta
from functools import partial
from typing import Final, Literal, NamedTuple, get_args

import httpx2
import pytest
from manage_testing import RpcError
from pydantic import SecretStr
from pyvelo.client import VcoClient, VcoClientProtocol
from pyvelo.client.exceptions import (
    NotForOneEnterpriseError,
    VcoApiError,
    VcoOperationError,
    VcoReadOnlyError,
    VcoTokenOwnerError,
    is_dead_token,
    is_revoke_of_ended_token,
)
from pyvelo.client.schemas.api_token import (
    ApiTokenId,
    ApiTokenValue,
    CreateApiToken,
    CreatedApiToken,
    CreateUserApiToken,
    RefreshApiToken,
)
from pyvelo.client.token_owner import token_details, token_owner
from pyvelo.core import RowsModifiedConfirmation
from pyvelo.core.errors import VcoError
from pyvelo.testing import make_jsonrpc_response
from token_vco import CREATED, EXPIRED, LEVELS, REFRESHED, REVOKED, LevelName, TokenVco

from ._client_support import make_client
from ._type_support import JsonObject, JsonValue, parse_json_object

type Scope = Literal["network", "enterpriseProxy", "enterprise"]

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
TOKEN_ID: Final = ApiTokenId(id_=5)
OLD_VALUE: Final = RefreshApiToken(api_token=SecretStr("invented-old-value"))
NEW_OF_USER: Final = CreateUserApiToken(
    name="pyvelo", lifetime_ms=MONTH_MS, enterprise_user_id=7
)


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


class TokenCalls(NamedTuple):
    create: Callable[[], Awaitable[CreatedApiToken]]
    download: Callable[[], Awaitable[ApiTokenValue]]
    revoke: Callable[[], Awaitable[RowsModifiedConfirmation]]
    refresh: Callable[[], Awaitable[ApiTokenValue]] | None


def network_calls(client: VcoClientProtocol) -> TokenCalls:
    group = client.network
    new = CreateApiToken(name="pyvelo", lifetime_ms=MONTH_MS)
    return TokenCalls(
        partial(group.create_network_api_token.send, new),
        partial(group.download_network_api_token.send, TOKEN_ID),
        partial(group.revoke_network_api_token.send, TOKEN_ID),
        partial(group.refresh_network_api_token.send, OLD_VALUE),
    )


def enterprise_proxy_calls(client: VcoClientProtocol) -> TokenCalls:
    group = client.enterprise_proxy
    return TokenCalls(
        partial(group.create_enterprise_proxy_api_token.send, NEW_OF_USER),
        partial(group.download_enterprise_proxy_api_token.send, TOKEN_ID),
        partial(group.revoke_enterprise_proxy_api_token.send, TOKEN_ID),
        None,
    )


def enterprise_calls(client: VcoClientProtocol) -> TokenCalls:
    group = client.enterprise
    return TokenCalls(
        partial(group.create_enterprise_api_token.send, NEW_OF_USER),
        partial(group.download_enterprise_api_token.send, TOKEN_ID),
        partial(group.revoke_enterprise_api_token.send, TOKEN_ID),
        partial(group.refresh_enterprise_api_token.send, OLD_VALUE),
    )


CALLS: Final[Mapping[Scope, Callable[[VcoClientProtocol], TokenCalls]]] = {
    "network": network_calls,
    "enterpriseProxy": enterprise_proxy_calls,
    "enterprise": enterprise_calls,
}


@pytest.mark.parametrize("scope", CALLS)
async def test_the_token_calls_send_what_the_vco_takes(scope: Scope) -> None:
    vco = Vco()
    calls = CALLS[scope](make_client(vco))
    assert (await calls.create()).id_ == 5
    assert (await calls.download()).token.get_secret_value() == SECRET
    assert (await calls.revoke()).rows == 1
    expected: list[tuple[JsonValue, JsonValue]] = [
        (f"{scope}/createApiToken", OF_OPERATOR if scope == "network" else OF_USER),
        (f"{scope}/downloadApiToken", {"id": 5}),
        (f"{scope}/revokeApiToken", {"id": 5}),
    ]
    if calls.refresh is not None:
        assert (await calls.refresh()).token.get_secret_value() == SECRET
        old: JsonObject = {"apiToken": "invented-old-value"}
        expected.append((f"{scope}/refreshApiToken", old))
    assert vco.sent == expected


@pytest.mark.parametrize("scope", CALLS)
async def test_a_read_only_client_refuses_them(scope: Scope) -> None:
    vco = Vco()
    for call in CALLS[scope](make_client(vco, read_only=True)):
        if call is not None:
            with pytest.raises(VcoReadOnlyError, match=f"{scope}/"):
                _ = await call()
    assert vco.sent == []


@pytest.mark.parametrize("scope", CALLS)
async def test_the_token_calls_are_refused_for_one_enterprise(scope: Scope) -> None:
    vco = Vco()
    for call in CALLS[scope](make_client(vco).for_enterprise(1)):
        if call is not None:
            with pytest.raises(NotForOneEnterpriseError, match=f"{scope}/"):
                _ = await call()
    assert vco.sent == []


async def test_a_token_value_shows_in_no_repr() -> None:
    answer = await network_calls(make_client(Vco())).download()
    for model in (answer, RefreshApiToken(api_token=SecretStr(SECRET))):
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


@pytest.mark.parametrize("refusal", [REFRESHED, REVOKED, EXPIRED])
@pytest.mark.parametrize("look_up", [token_owner, token_details])
async def test_a_dead_token_is_refused_after_one_request(
    refusal: RpcError, look_up: Callable[[VcoClient], Awaitable[object]]
) -> None:
    vco = TokenVco()
    token = vco.add_token("enterprise")
    token.dead = refusal
    with pytest.raises(VcoOperationError) as refused:
        _ = await look_up(make_client(vco, token=token.value))
    assert is_dead_token(refused.value)
    assert refused.value.error == refusal.message
    assert len(vco.arrived) == 1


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


@pytest.mark.parametrize(
    ("entry", "shown"),
    [
        ({"message": "taken"}, "\n  - taken"),
        ({"code": "C1", "message": "taken"}, "\n  - [C1] taken"),
        ({"path": "a.b", "message": "taken"}, "\n  - a.b: taken"),
        ({"code": "C1", "path": "a.b", "message": "taken"}, "\n  - [C1] a.b: taken"),
    ],
)
def test_a_refusal_shows_only_what_its_entry_has(
    entry: dict[str, str], shown: str
) -> None:
    error = VcoOperationError("m", "validationError", data={"error": [entry]})
    assert str(error) == f"m failed: validationError{shown}"


TAKEN: Final[JsonObject] = {"message": "taken"}
OLD: Final[JsonObject] = {"path": "a.b", "message": "old"}


@pytest.mark.parametrize(
    "make", [partial(VcoOperationError, "m"), partial(VcoApiError, 1)]
)
@pytest.mark.parametrize(
    ("data", "lines"),
    [
        ({"error": TAKEN}, ""),
        ({"error": "taken"}, ""),
        ({"error": True}, ""),
        ({"error": ["taken", None, 7]}, ""),
        ({"error": None, "warning": "old"}, ""),
        ({"warning": OLD}, ""),
        ({"error": ["odd", TAKEN]}, "\n  - taken"),
        ({"error": [TAKEN], "warning": "old"}, "\n  - taken"),
        ({"error": "taken", "warning": [OLD]}, "\n  - [warning] a.b: old"),
    ],
)
def test_data_of_any_shape_is_shown_whole_beside_the_entries_it_has(
    make: Callable[..., VcoError], data: JsonObject, lines: str
) -> None:
    assert str(make("validationError", data=data)).endswith(
        f": validationError ({data}){lines}"
    )


@pytest.mark.parametrize(
    ("data", "shown"),
    [
        ({"error": [], "warning": None}, " ({'error': [], 'warning': None})"),
        ({"error": [{}]}, "\n  - "),
        ({"error": [TAKEN], "warning": [OLD]}, "\n  - taken\n  - [warning] a.b: old"),
        ({"error": None, "warning": [OLD]}, "\n  - [warning] a.b: old"),
        ({"error": [TAKEN], "warning": None}, "\n  - taken"),
    ],
)
def test_data_with_entries_alone_is_shown_as_a_list(
    data: JsonObject, shown: str
) -> None:
    error = VcoOperationError("m", "validationError", data=data)
    assert str(error) == f"m failed: validationError{shown}"


GONE: Final = "Token record does not exist"


@pytest.mark.parametrize(
    ("code", "messages", "ended"),
    [
        (-32003, ["Token has already been Revoked"], True),
        (-32003, [GONE], True),
        (-32000, [GONE], False),
        (-32003, ["Token is protected", GONE], False),
        (-32003, [], False),
    ],
)
def test_a_revoke_of_a_token_that_ended_before_is_told_apart(
    code: int, messages: list[str], *, ended: bool
) -> None:
    data = {"error": [{"message": message} for message in messages]}
    error = VcoOperationError("m", "validationError", code=code, data=data)
    assert is_revoke_of_ended_token(error) is ended
    assert not is_revoke_of_ended_token(VcoOperationError("m", GONE, code=code))
