import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from itertools import count
from threading import Lock
from typing import Final, Literal, NamedTuple, final
from uuid import UUID

import httpx2
from api_tokens import jwt_with
from manage_testing import RpcError, make_error_response, make_jsonrpc_response
from pyvelo.core.json import Json, dig, is_dict
from tls_support import LostAnswerError

type LevelName = Literal["operator", "msp", "enterprise"]
type Failure = Literal["refused", "lost", "HTTP error"]
type Params = Mapping[str, Json]

PASSWORD: Final = "invented-pässword"
COOKIE_NAME: Final = "velocloud.session"
COOKIE_START: Final = "invented-cookie-"
PASSWORD_HASH: Final = "invented-password-hash"
SALT: Final = "invented-salt"
WRONG_LOGIN: Final = "Invalid username or password"
REFUSED_ON_PURPOSE: Final = "refused on purpose"
CREATED: Final = datetime(2026, 12, 29, 12, 0, 0, tzinfo=UTC)
LIFETIME: Final = timedelta(days=30)

NAME_TAKEN: Final = RpcError(
    -32003,
    "validationError",
    {"error": [{"message": "Cannot create API token due to duplicate token name"}]},
)
ALREADY_REVOKED: Final = RpcError(
    -32003,
    "validationError",
    {"error": [{"message": "Token has already been Revoked"}]},
)
NO_SUCH_TOKEN: Final = RpcError(
    -32003,
    "validationError",
    {"error": [{"message": "Token record does not exist"}]},
)
NOT_ALLOWED: Final = RpcError(-32603, "not allowed for this user")
NO_SESSION: Final = RpcError(-32000, "tokenError [session expired or missing]")
ALREADY_DOWNLOADED: Final = RpcError(-32603, "API token was already downloaded")
REFRESHED: Final = RpcError(-32000, "tokenError [api token invalid]")
REVOKED: Final = RpcError(-32000, "tokenError [Invalid API Token]")
EXPIRED: Final = RpcError(-32000, "tokenError [API Token has expired]")

UUID_NUMBERS: Final = count(1)

OTHER_LEVEL: Final[Mapping[tuple[LevelName, str], RpcError]] = {
    ("enterprise", "enterpriseProxy/getEnterpriseProxy"): RpcError(
        -32603,
        "user type [ENTERPRISE_USER] not allowed to method"
        " [enterpriseProxy/getEnterpriseProxy]",
    ),
    ("msp", "enterprise/getEnterprise"): RpcError(-32003, "validationError"),
}


class Level(NamedTuple):
    scope: str
    login: str
    username: str
    user_id: int
    read_user: str
    owner_id: int
    read_owner: str | None

    @property
    def user_row(self) -> dict[str, Json]:
        return {
            "id": self.user_id,
            "username": self.username,
            "password": PASSWORD_HASH,
            "salt": SALT,
        }

    @property
    def token_owner(self) -> dict[str, Json]:
        if self.read_owner is None:
            return {"createdForOperatorUserId": self.user_id}
        return {
            "createdForEnterpriseUserId": self.user_id,
            f"{self.scope}Id": self.owner_id,
        }


LEVELS: Final[Mapping[LevelName, Level]] = {
    "operator": Level(
        "network",
        "operatorLogin",
        "olga@example.invalid",
        31,
        "operatorUser/getOperatorUser",
        1,
        None,
    ),
    "msp": Level(
        "enterpriseProxy",
        "enterpriseLogin",
        "mara@example.invalid",
        32,
        "enterpriseProxy/getEnterpriseProxyUser",
        7,
        "enterpriseProxy/getEnterpriseProxy",
    ),
    "enterprise": Level(
        "enterprise",
        "enterpriseLogin",
        "emil@example.invalid",
        33,
        "enterpriseUser/getEnterpriseUser",
        8,
        "enterprise/getEnterprise",
    ),
}
OWNER_NAMES: Final[Mapping[LevelName, str]] = {
    "operator": "Example Network",
    "msp": "Example Partner",
    "enterprise": "Example Customer",
}


class Arrived(NamedTuple):
    method: str
    """The JSON-RPC method, or the path after /portal/rest/."""
    credential: str | None
    """The cookie's or the token's value."""
    params: dict[str, Json]


@final
class Token:
    def __init__(
        self, id_: int, name: str, level: LevelName, lifetime: timedelta
    ) -> None:
        self.id_ = id_
        self.name = name
        self.level: LevelName = level
        self.uuid = str(UUID(int=next(UUID_NUMBERS)))
        self.expires = CREATED + lifetime
        self.downloaded = False
        self.dead: RpcError | None = None
        self.values: list[str] = []
        self.renew()

    def renew(self) -> None:
        self.values.append(
            jwt_with({"tokenUuid": self.uuid, "number": len(self.values)})
        )

    @property
    def value(self) -> str:
        return self.values[-1]

    @property
    def row(self) -> dict[str, Json]:
        return {
            "id": self.id_,
            "name": self.name,
            "tokenUuid": self.uuid,
            "created": CREATED.isoformat(),
            "expiration": self.expires.isoformat(),
            "networkId": 1,
            **LEVELS[self.level].token_owner,
        }


@final
class TokenVco:
    """Answers the logins and token calls, as an answer of ``tls_server``."""

    def __init__(self) -> None:
        self.arrived: list[Arrived] = []
        self.sessions: dict[str, LevelName] = {}
        self.tokens: dict[int, Token] = {}
        self._cookies_given = 0
        self._failing: dict[str, Failure | RpcError] = {}
        self._one_at_a_time = Lock()

    @property
    def methods(self) -> list[str]:
        return [request.method for request in self.arrived]

    def failing(self, method: str, how: Failure | RpcError) -> None:
        """Make the next request of *method* fail; an error is the VCO's answer."""
        self._failing[method] = how

    def add_token(
        self,
        level: LevelName,
        *,
        name: str = "made elsewhere",
        lifetime: timedelta = LIFETIME,
    ) -> Token:
        token = Token(101 + len(self.tokens), name, level, lifetime)
        self.tokens[token.id_] = token
        return token

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        with self._one_at_a_time:
            path = request.url.path
            if path == "/portal/":
                return self._called(request)
            return self._rest(path.removeprefix("/portal/rest/"), request)

    def _rest(self, method: str, request: httpx2.Request) -> httpx2.Response:
        body: Json = json.loads(request.content or b"{}")
        assert is_dict(body)
        cookie = _cookie(request)
        self.arrived.append(Arrived(method, cookie, body))
        how = self._failing.pop(method, None)
        if how in ("refused", "HTTP error"):
            return httpx2.Response(500, text=REFUSED_ON_PURPOSE)
        if method == "logout":
            _ = self.sessions.pop(cookie or "", None)
            answer = httpx2.Response(200)
        else:
            answer = self._log_in(method.removeprefix("login/"), body)
        if how == "lost":
            raise LostAnswerError
        return answer

    def _log_in(self, login: str, body: Params) -> httpx2.Response:
        for name, level in LEVELS.items():
            given = (login, body.get("username"), body.get("password"))
            if given == (level.login, level.username, PASSWORD):
                self._cookies_given += 1
                cookie = f"{COOKIE_START}{self._cookies_given}"
                self.sessions[cookie] = name
                set_cookie = f"{COOKIE_NAME}={cookie}; Path=/; HttpOnly; Secure"
                return httpx2.Response(200, headers={"Set-Cookie": set_cookie})
        return httpx2.Response(200, json={"error": {"message": WRONG_LOGIN}})

    def _called(self, request: httpx2.Request) -> httpx2.Response:
        body: Json = json.loads(request.content)
        method, params = dig(body, "method"), dig(body, "params")
        assert isinstance(method, str)
        assert is_dict(params)
        header = request.headers.get("Authorization")
        credential = (
            _cookie(request) if header is None else header.removeprefix("Token ")
        )
        self.arrived.append(Arrived(method, credential, params))
        how = self._failing.pop(method, None)
        if how == "refused":
            how = RpcError(-32603, REFUSED_ON_PURPOSE)
        if isinstance(how, RpcError):
            return httpx2.Response(200, json=make_error_response(how))
        if how == "HTTP error":
            return httpx2.Response(500, text=REFUSED_ON_PURPOSE)
        try:
            level = self._level_of(credential, by_token=header is not None)
            answer = make_jsonrpc_response(self._result(level, method, params))
        except RpcError as error:
            answer = make_error_response(error)
        if how == "lost":
            raise LostAnswerError
        return httpx2.Response(200, json=answer)

    def _level_of(self, credential: str | None, *, by_token: bool) -> LevelName:
        if not by_token:
            if credential not in self.sessions:
                raise NO_SESSION
            return self.sessions[credential]
        for token in self.tokens.values():
            if credential in token.values:
                if token.dead is not None:
                    raise token.dead
                if credential != token.value:
                    raise REFRESHED
                return token.level
        raise REVOKED

    def _result(self, name: LevelName, method: str, params: Params) -> Json:
        level = LEVELS[name]
        if (name, method) in OTHER_LEVEL:
            raise OTHER_LEVEL[name, method]
        if method == level.read_owner:
            return {
                "id": level.owner_id,
                "name": OWNER_NAMES[name],
                "created": CREATED.isoformat(),
            }
        if method == level.read_user:
            if params not in ({"username": level.username}, {"id": level.user_id}):
                raise NOT_ALLOWED
            return level.user_row
        scope, _, action = method.partition("/")
        if action == "refreshApiToken" and scope != "enterpriseProxy":
            return self._refresh(name, scope, params)
        if scope != level.scope:
            raise NOT_ALLOWED
        actions: Mapping[str, Callable[[LevelName, Params], Json]] = {
            "getApiTokens": self._rows,
            "createApiToken": self._create,
            "downloadApiToken": self._download,
            "revokeApiToken": self._revoke,
        }
        if action not in actions:
            raise NOT_ALLOWED
        return actions[action](name, params)

    def _rows(self, name: LevelName, _params: Params) -> Json:
        return [token.row for token in self.tokens.values() if token.level == name]

    def _create(self, level: LevelName, params: Params) -> Json:
        name, lifetime = params.get("name"), params.get("lifetimeMs")
        for_user = {} if level == "operator" else {"enterpriseUserId"}
        assert params.keys() == {"name", "lifetimeMs", *for_user}
        assert isinstance(name, str)
        assert type(lifetime) is int
        if any((t.level, t.name) == (level, name) for t in self.tokens.values()):
            raise NAME_TAKEN
        token = self.add_token(
            level, name=name, lifetime=timedelta(milliseconds=lifetime)
        )
        return {"id": token.id_, "rows": 1}

    def _named(self, level: LevelName, params: Params) -> Token:
        id_ = params.get("id")
        token = self.tokens.get(id_) if type(id_) is int else None
        if token is None or token.level != level:
            raise NOT_ALLOWED
        return token

    def _download(self, level: LevelName, params: Params) -> Json:
        token = self._named(level, params)
        if token.downloaded:
            raise ALREADY_DOWNLOADED
        token.downloaded = True
        return {"token": token.value}

    def _revoke(self, level: LevelName, params: Params) -> Json:
        if params.get("id") not in self.tokens:
            raise NO_SUCH_TOKEN
        token = self._named(level, params)
        if token.dead is REVOKED:
            raise ALREADY_REVOKED
        token.dead = REVOKED
        return {"rows": 1}

    def _refresh(self, level: LevelName, scope: str, params: Params) -> Json:
        if (scope == "network") != (level == "operator"):
            raise NOT_ALLOWED
        for token in self.tokens.values():
            if token.level == level and token.value == params.get("apiToken"):
                token.renew()
                return {"token": token.value}
        raise NOT_ALLOWED


def as_json(text: str) -> str:
    return json.dumps(text)[1:-1]


def leaked(text: str, *secrets: str) -> list[str]:
    return [one for one in secrets if one in text or as_json(one) in text]


def _cookie(request: httpx2.Request) -> str | None:
    name, _, value = request.headers.get("Cookie", "").partition("=")
    return value if name == COOKIE_NAME else None
