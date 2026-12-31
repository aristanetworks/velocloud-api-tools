import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from itertools import count
from threading import Lock
from typing import Final, Literal, NamedTuple, final
from uuid import UUID

import httpx2
from api_tokens import jwt_with
from fake_vco import (
    CANCEL_REACTIVATION,
    CLONE,
    DELETE_EDGE,
    DISABLE_BACKHAUL,
    DISABLE_HUB,
    EDGE_LIST,
    EDGES,
    ENABLE_BACKHAUL,
    ENABLE_HUB,
    MOVE,
    PROFILES,
    PROVISION,
    RENEW_KEY,
    REQUEST_REACTIVATION,
    SECRETS,
    SERVICES_READ,
    STACK,
    UPDATE,
    FakeVco,
    client_of,
)
from fake_vco_groups import DELETE_GROUP, INSERT_GROUP
from fake_vco_hubs import DELETE_PROFILE
from fake_vco_renames import RENAME_EDGE, RENAME_PROFILE, UPDATE_GROUP
from lab_vco import VERSION_READ
from manage_testing import RpcError, make_error_response, make_jsonrpc_response
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.core.json import Json, dig, is_dict
from pyvelo.manage.needed_rights import EVERY_RIGHT
from pyvelo.manage.rights import Action, Right, lacking
from pyvelo.manage.tokens.runs.choice import client_for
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

NOT_OF_THE_MSP: Final = RpcError(
    -32603, "MSP user does not have permission to access requested enterprise"
)
NO_SUCH_ENTERPRISE: Final = RpcError(
    -32603, "unable to find enterprise for operator enterprise context"
)
OWN_ENTERPRISE: Final = "enterprise/getEnterprise"
SESSION_RIGHTS: Final = "role/getSessionPrivileges"
OPERATOR_LIST: Final = "network/getNetworkEnterprises"
MSP_LIST: Final = "enterpriseProxy/getEnterpriseProxyEnterprises"
APPLICATIONS: Final = "configuration/getIdentifiableApplications"


def closed_to(user_type: str, method: str) -> RpcError:
    return RpcError(-32603, f"user type [{user_type}] not allowed to method [{method}]")


def without_right(right: Right, method: str) -> RpcError:
    named = f" [{right}]"
    if method.startswith("configuration/"):
        named = "s"
    return RpcError(
        -32603, f"user does not have privilege{named} required to access [{method}]"
    )


OTHER_LEVEL: Final[Mapping[tuple[LevelName, str], RpcError]] = {
    **{
        ("enterprise", method): closed_to("ENTERPRISE_USER", method)
        for method in ("enterpriseProxy/getEnterpriseProxy", OPERATOR_LIST, MSP_LIST)
    },
    ("msp", OPERATOR_LIST): closed_to("MSP_USER", OPERATOR_LIST),
    ("msp", OWN_ENTERPRISE): RpcError(-32003, "validationError"),
}


def _on(name: str, *actions: Action) -> frozenset[Right]:
    return frozenset(Right(action, name) for action in actions)


_PROFILE: Final = "ENTERPRISE_PROFILE"
_UPDATE_EDGE: Final = _on("EDGE", "UPDATE")
NEEDED: Final[Mapping[str, frozenset[Right]]] = {
    OWN_ENTERPRISE: _on("ENTERPRISE", "READ"),
    APPLICATIONS: _on("ENTERPRISE", "READ"),
    VERSION_READ: frozenset(),
    PROFILES: _on(_PROFILE, "READ"),
    "configuration/getConfiguration": _on(_PROFILE, "READ"),
    CLONE: _on(_PROFILE, "CREATE"),
    RENAME_PROFILE: _on(_PROFILE, "UPDATE"),
    UPDATE: _on(_PROFILE, "UPDATE"),
    DELETE_PROFILE: _on(_PROFILE, "DELETE"),
    EDGES: _on("EDGE", "READ"),
    EDGE_LIST: _on("EDGE", "READ"),
    STACK: _on("EDGE", "READ") | _on(_PROFILE, "READ"),
    PROVISION: _on("EDGE", "CREATE"),
    REQUEST_REACTIVATION: _on("EDGE", "CREATE"),
    CANCEL_REACTIVATION: _on("EDGE", "CREATE"),
    RENEW_KEY: _UPDATE_EDGE,
    DELETE_EDGE: _on("EDGE", "DELETE"),
    RENAME_EDGE: _UPDATE_EDGE,
    ENABLE_HUB: _UPDATE_EDGE,
    DISABLE_HUB: _UPDATE_EDGE,
    ENABLE_BACKHAUL: _UPDATE_EDGE,
    DISABLE_BACKHAUL: _UPDATE_EDGE,
    MOVE: _UPDATE_EDGE | _on(_PROFILE, "UPDATE"),
    SECRETS: _UPDATE_EDGE | _on("ENTERPRISE_KEYS", "UPDATE"),
    INSERT_GROUP: _on("OBJECT_GROUP", "CREATE"),
    UPDATE_GROUP: _on("OBJECT_GROUP", "UPDATE"),
    DELETE_GROUP: _on("OBJECT_GROUP", "DELETE"),
    "enterprise/getObjectGroups": _on("OBJECT_GROUP", "READ"),
    SERVICES_READ: _on("NETWORK_SERVICE", "READ"),
    "license/getEnterpriseEdgeLicenses": _on("LICENSE", "READ"),
}
OPEN_TO_EVERY_OPERATOR: Final = _on("ENTERPRISE", "READ") | _on("EDGE", "READ")
"""What an operator may do in an enterprise that gave operators no access."""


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


TOKEN_ACTIONS: Final = (
    "getApiTokens",
    "createApiToken",
    "downloadApiToken",
    "revokeApiToken",
    "refreshApiToken",
)
OF_NO_ENTERPRISE: Final = frozenset(
    {
        SESSION_RIGHTS,
        OPERATOR_LIST,
        MSP_LIST,
        *(level.read_user for level in LEVELS.values()),
        *(level.read_owner for level in LEVELS.values() if level.read_owner),
        *(
            f"{level.scope}/{action}"
            for level in LEVELS.values()
            for action in TOKEN_ACTIONS
        ),
    }
)
"""The methods that no enterprise's ID is sent with."""


class Msp(NamedTuple):
    name: str
    hidden: set[int]
    """The IDs of the enterprises that are not its own."""


class Arrived(NamedTuple):
    method: str
    """The JSON-RPC method, or the path after /portal/rest/."""
    credential: str | None
    """The cookie's or the token's value."""
    params: dict[str, Json]


@final
class Token:
    def __init__(
        self,
        id_: int,
        name: str,
        level: LevelName,
        lifetime: timedelta,
        owner_id: int,
    ) -> None:
        self.id_ = id_
        self.name = name
        self.level: LevelName = level
        self.owner_id = owner_id
        self.uuid = str(UUID(int=next(UUID_NUMBERS)))
        self.expires = CREATED + lifetime
        self.downloaded = False
        self.dead: RpcError | None = None
        self.rights: frozenset[Right] = EVERY_RIGHT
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
            **LEVELS[self.level]._replace(owner_id=self.owner_id).token_owner,
        }


@final
class TokenVco:
    """Answers the logins and token calls, as an answer of ``tls_server``."""

    def __init__(self, *enterprises: FakeVco) -> None:
        self.enterprises = {one.enterprise_id: one for one in enterprises}
        self.msps = {LEVELS["msp"].owner_id: Msp(OWNER_NAMES["msp"], set())}
        self.probed_for_an_enterprise = False
        """Whether a token of another level may ask for its own enterprise."""
        self.closed_to_the_operator: set[int] = set()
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
        owner_id: int | None = None,
    ) -> Token:
        owner = LEVELS[level].owner_id if owner_id is None else owner_id
        token = Token(101 + len(self.tokens), name, level, lifetime, owner)
        self.tokens[token.id_] = token
        return token

    def client(
        self, token: Token, enterprise_id: int | None = None
    ) -> VcoClientProtocol:
        return client_for(client_of(self, token.value), enterprise_id)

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
            if header is None:
                token, level = None, self._level_of_login(credential)
            else:
                token = self._token_with(credential)
                level = token.level
            asked = None if token is None else self._enterprise(token, method, params)
            owner_id = LEVELS[level].owner_id if token is None else token.owner_id
            answered = (
                httpx2.Response(
                    200,
                    json=make_jsonrpc_response(
                        _privileges(token)
                        if token is not None and method == SESSION_RIGHTS
                        else self._result(level, owner_id, method, params)
                    ),
                )
                if asked is None
                else asked(request)
            )
        except RpcError as error:
            answered = httpx2.Response(200, json=make_error_response(error))
        if how == "lost":
            raise LostAnswerError
        return answered

    def _asked_id(self, token: Token, method: str, params: Params) -> int | None:
        """The ID of the enterprise of a call; None for a call of none."""
        if not self.enterprises:
            return None
        if method not in NEEDED:
            assert method in OF_NO_ENTERPRISE, f"{method} is not in NEEDED"
            return None
        if token.level == "enterprise":
            return token.owner_id
        if method == VERSION_READ:
            return next(iter(self.enterprises))
        id_ = params.get("enterpriseId")
        if method == OWN_ENTERPRISE and id_ is None and self.probed_for_an_enterprise:
            return None
        assert type(id_) is int, f"{method} without the enterprise's ID"
        return id_

    def _enterprise(self, token: Token, method: str, params: Params) -> FakeVco | None:
        id_ = self._asked_id(token, method, params)
        if id_ is None:
            return None
        if token.level == "msp" and (
            id_ in self.msps[token.owner_id].hidden or id_ not in self.enterprises
        ):
            raise NOT_OF_THE_MSP
        if id_ not in self.enterprises:
            raise NO_SUCH_ENTERPRISE
        missing = lacking(token.rights, NEEDED[method])
        if method == APPLICATIONS and not lacking(token.rights, _on(_PROFILE, "READ")):
            missing = ()
        if token.level == "operator" and id_ in self.closed_to_the_operator:
            missing = missing or lacking(OPEN_TO_EVERY_OPERATOR, NEEDED[method])
        if missing:
            raise without_right(missing[0], method)
        enterprise = self.enterprises[id_]
        enterprise.encrypts_secrets = token.level == "msp"
        return enterprise

    def _level_of_login(self, cookie: str | None) -> LevelName:
        if cookie is None or cookie not in self.sessions:
            raise NO_SESSION
        return self.sessions[cookie]

    def _token_with(self, credential: str | None) -> Token:
        for token in self.tokens.values():
            if credential in token.values:
                if token.dead is not None:
                    raise token.dead
                if credential != token.value:
                    raise REFRESHED
                return token
        raise REVOKED

    def _result(
        self, name: LevelName, owner_id: int, method: str, params: Params
    ) -> Json:
        level = LEVELS[name]
        if (name, method) in OTHER_LEVEL:
            raise OTHER_LEVEL[name, method]
        if (name, method) in (("operator", OPERATOR_LIST), ("msp", MSP_LIST)):
            hidden = self.msps[owner_id].hidden if name == "msp" else ()
            return [
                one.enterprise_row
                for id_, one in self.enterprises.items()
                if id_ not in hidden
            ]
        if method == level.read_owner:
            owner = self.msps[owner_id].name if name == "msp" else OWNER_NAMES[name]
            return {
                "id": owner_id,
                "name": owner,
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


def _privileges(token: Token) -> Json:
    return {
        "SDWAN": [
            {"object": right.object, "action": right.action, "isDeny": False}
            for right in sorted(token.rights)
        ]
    }


def as_json(text: str) -> str:
    return json.dumps(text)[1:-1]


def leaked(text: str, *secrets: str) -> list[str]:
    return [one for one in secrets if one in text or as_json(one) in text]


def _cookie(request: httpx2.Request) -> str | None:
    name, _, value = request.headers.get("Cookie", "").partition("=")
    return value if name == COOKIE_NAME else None
