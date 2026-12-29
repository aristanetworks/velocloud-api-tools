"""A login with a user name and password, for the calls that make API tokens."""

import asyncio
import json
import logging
import ssl
from collections.abc import AsyncGenerator, Awaitable, Coroutine, Generator
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from threading import Lock
from typing import Final, Literal, Protocol, final

import httpx2
from anyio import CancelScope
from pydantic import BaseModel, SecretStr, ValidationError

from pyvelo.client.endpoints import Call
from pyvelo.client.exceptions import VcoHttpError, VcoOperationError
from pyvelo.client.groups.enterprise import EnterpriseGroup
from pyvelo.client.groups.enterprise_proxy import EnterpriseProxyGroup
from pyvelo.client.protocol import check_rpc_result, guard_tls_handshake
from pyvelo.client.schemas.api_token import (
    EnterpriseOwner,
    GetUserByName,
    MspOwner,
    OperatorOwner,
    TokenOwner,
)
from pyvelo.client.schemas.enterprise import EnterpriseResult, GetEnterprise
from pyvelo.client.schemas.enterprise_proxy import (
    EnterpriseProxyResult,
    GetEnterpriseProxy,
)
from pyvelo.client.token_owner import ENTERPRISE_USER_BY_NAME, MSP_USER_BY_NAME
from pyvelo.core import JsonRpcRequest, JsonRpcResponse, VcoModel
from pyvelo.core.json import Json, dig

logger = logging.getLogger(__name__)

_TIMEOUT: Final = 60.0
_LOGOUT_LIMIT: Final = 5.0
_PATIENCE: Final = 5.0
"""How long a cancelled login or logout is still waited for."""
_SESSION_COOKIE: Final = "velocloud.session"


@final
class _WireLog:
    """Keeps httpcore2 from logging, at DEBUG, the headers that carry the cookie."""

    def __init__(self) -> None:
        self._logger = logging.getLogger("httpcore2")
        self._lock = Lock()
        self._logins = 0
        self._level = self._logger.level

    @contextmanager
    def quiet(self) -> Generator[None]:
        """Raise the level to INFO, until the last login that asked for it has ended."""
        with self._lock:
            if self._logins == 0:
                self._level = self._logger.level
                level = max(self._logger.getEffectiveLevel(), logging.INFO)
                self._logger.setLevel(level)
            self._logins += 1
        try:
            yield
        finally:
            with self._lock:
                self._logins -= 1
                if self._logins == 0:
                    self._logger.setLevel(self._level)


_WIRE_LOG: Final = _WireLog()


class LoginRefused(Exception):  # noqa: N818 (a refusal, not a failure)
    """The VCO opened no session, or one that is of no use here."""


class UnreadableAnswerError(Exception):
    """An answer of the VCO is not what its method gives; the call may have worked."""

    def __init__(self, method: str) -> None:
        """The error for *method*; it quotes nothing, as the answer may hold a token."""
        self.method: str = method
        super().__init__(f"the answer to {method} cannot be read")


class Sender(Protocol):
    """Sends calls to one VCO, signed with a login's session or with an API token."""

    async def send[Req: VcoModel, Res: BaseModel](
        self, call: Call[..., Req, Res], request: Req
    ) -> Res:
        """The result of *call*; its errors are those of `LoginSession.send`."""
        ...


@final
class LoginSession:
    """An open login; `logged_in` makes it."""

    def __init__(self, client: httpx2.AsyncClient) -> None:
        """Send with *client*, which holds the session's cookie."""
        self._client = client

    async def send[Req: VcoModel, Res: BaseModel](
        self, call: Call[..., Req, Res], request: Req
    ) -> Res:
        """The result of *call*, sent once.

        Raises `VcoOperationError` when the VCO refused it. After any other error it may
        have worked: `VcoEmptyResultError`, `VcoHttpError`, `UnreadableAnswerError`, and
        `OSError` when no answer came.
        """
        method = call.method
        body = JsonRpcRequest(method=method, params=call.adjusted(request))
        response = await _post(
            self._client, "/portal/", body.model_dump_json(by_alias=True)
        )
        try:
            answer = JsonRpcResponse[call.result].model_validate_json(response.content)
        except ValidationError:
            answer = None
        # Raised outside the handler: the validation error holds the whole answer.
        if answer is None:
            raise UnreadableAnswerError(method)
        return check_rpc_result(method, answer)


@asynccontextmanager
async def logged_in(
    host: str,
    username: str,
    password: SecretStr,
    *,
    operator: bool,
    verify: Literal[True] | ssl.SSLContext,
) -> AsyncGenerator[LoginSession]:
    """Log in to *host*, and log out at the end, also after an error or a cancellation.

    The login is sent once. Raises `LoginRefused`, `VcoHttpError`, or `OSError` when no
    answer came. A malformed *host* or proxy setting raises `httpx2.InvalidURL`,
    `ValueError` or `ImportError` before anything is sent. A logout that fails is only
    logged.
    """
    with _WIRE_LOG.quiet():
        async with httpx2.AsyncClient(
            base_url=f"https://{host}",
            headers={"Content-Type": "application/json"},
            verify=verify,
            timeout=_TIMEOUT,
            follow_redirects=False,
            event_hooks={"request": [guard_tls_handshake]},
        ) as client:
            try:
                await seen_through(
                    _log_in(client, username, password, operator=operator)
                )
                yield LoginSession(client)
            finally:
                if _has_session(client):
                    with CancelScope(shield=True):
                        await seen_through(_log_out(client))


@dataclass(frozen=True, slots=True)
class OperatorLogin:
    """An operator's login."""


@dataclass(frozen=True, slots=True, kw_only=True)
class _OwnedLogin:
    owner_id: int
    name: str
    """The name of the MSP or enterprise."""
    user_id: int


@dataclass(frozen=True, slots=True, kw_only=True)
class MspLogin(_OwnedLogin):
    """The login of a user of the MSP *owner_id*."""


@dataclass(frozen=True, slots=True, kw_only=True)
class EnterpriseLogin(_OwnedLogin):
    """The login of a user of the enterprise *owner_id*."""


type LoginLevel = OperatorLogin | MspLogin | EnterpriseLogin


async def login_level(
    session: LoginSession, username: str, *, operator: bool
) -> LoginLevel:
    """Whose login *session* is, as the VCO tells it; an *operator*'s needs no question.

    Raises `LoginRefused` when it is neither an MSP's nor an enterprise's, and what
    `LoginSession.send` raises.
    """
    if operator:
        return OperatorLogin()
    by_name = GetUserByName(username=username)
    msp = await _unless_refused(_own_msp(session))
    if not isinstance(msp, VcoOperationError):
        user = await session.send(MSP_USER_BY_NAME, by_name)
        return _msp_login(msp, user.id_)
    enterprise = await _unless_refused(_own_enterprise(session))
    if not isinstance(enterprise, VcoOperationError):
        user = await session.send(ENTERPRISE_USER_BY_NAME, by_name)
        return _enterprise_login(enterprise, user.id_)
    raise LoginRefused(
        f"the VCO names no MSP and no enterprise for this login: {msp}; {enterprise}"
    )


async def owner_level(sender: Sender, owner: TokenOwner) -> LoginLevel:
    """The level of *owner*, whose token *sender* sends with, as the VCO names it.

    Raises what `LoginSession.send` raises.
    """
    match owner:
        case OperatorOwner():
            return OperatorLogin()
        case MspOwner():
            return _msp_login(await _own_msp(sender), owner.user_id)
        case EnterpriseOwner():
            return _enterprise_login(await _own_enterprise(sender), owner.user_id)


def _own_msp(sender: Sender) -> Awaitable[EnterpriseProxyResult]:
    return sender.send(EnterpriseProxyGroup.get_enterprise_proxy, GetEnterpriseProxy())


def _own_enterprise(sender: Sender) -> Awaitable[EnterpriseResult]:
    return sender.send(EnterpriseGroup.get_enterprise, GetEnterprise())


def _msp_login(msp: EnterpriseProxyResult, user_id: int) -> MspLogin:
    if not isinstance(msp.name, str):
        raise UnreadableAnswerError(EnterpriseProxyGroup.get_enterprise_proxy.method)
    return MspLogin(owner_id=msp.id_, name=msp.name, user_id=user_id)


def _enterprise_login(enterprise: EnterpriseResult, user_id: int) -> EnterpriseLogin:
    return EnterpriseLogin(
        owner_id=enterprise.id_, name=enterprise.name, user_id=user_id
    )


async def _unless_refused[Res](answer: Awaitable[Res]) -> Res | VcoOperationError:
    """The *answer*, or the VCO's refusal of the call to a user of another level."""
    try:
        return await answer
    except VcoOperationError as error:
        # Such an error is about the session itself, which has ended.
        if error.error.startswith("tokenError"):
            raise
        return error


class _LoginAnswer(BaseModel):
    error: Json = None


async def _log_in(
    client: httpx2.AsyncClient, username: str, password: SecretStr, *, operator: bool
) -> None:
    kind = "operator" if operator else "enterprise"
    response = await _post(
        client,
        f"/portal/rest/login/{kind}Login",
        json.dumps({"username": username, "password": password.get_secret_value()}),
    )
    try:
        error = _LoginAnswer.model_validate_json(response.content).error
    except ValidationError:
        error = None
    if error is not None:
        advice = (
            "The user of an MSP or enterprise logs in without --operator."
            if operator
            else "An operator's user logs in with --operator."
        )
        message = dig(error, "message")
        told = message if isinstance(message, str) else "The VCO refused the login"
        raise LoginRefused(f"{told}. {advice}")
    if not _has_session(client):
        raise LoginRefused(
            "The VCO opened no session for this user name and password, and did not "
            "say why. Make the token in its web interface, and save it with: token add"
        )


async def _log_out(client: httpx2.AsyncClient) -> None:
    try:
        async with asyncio.timeout(_LOGOUT_LIMIT):
            _ = await _post(client, "/portal/rest/logout", "")
    except (OSError, VcoHttpError) as error:
        logger.warning(
            "The logout was not confirmed: %s", str(error) or "no answer in time"
        )


def _has_session(client: httpx2.AsyncClient) -> bool:
    return any(cookie.name == _SESSION_COOKIE for cookie in client.cookies.jar)


async def _post(client: httpx2.AsyncClient, path: str, body: str) -> httpx2.Response:
    """The successful answer to *body*; an error tells nothing of what was sent."""
    try:
        response = await client.post(path, content=body)
    except httpx2.RequestError as error:
        failure = connection_error(client.base_url.netloc.decode("ascii"), error)
    else:
        if response.is_success:
            return response
        status = response.status_code
        # The body could repeat the request.
        failure = VcoHttpError(status, httpx2.codes.get_reason_phrase(status))
    # Raised outside the handler: httpx2's error holds the request.
    raise failure


_CLOSED: Final = "Server disconnected without sending a response."
"""What httpcore2 says of a connection that ended before an answer began."""


def connection_error(host: str, error: httpx2.RequestError) -> OSError:
    """*error* of a request to *host*, without the request that it holds."""
    if isinstance(error, httpx2.TimeoutException):
        return TimeoutError(f"{host} did not answer in time")
    if isinstance(error, httpx2.ReadError | httpx2.WriteError) or str(error) == _CLOSED:
        return OSError(f"{host} closed the connection before it answered")
    # Any other text can quote a header, and so the cookie.
    connecting = isinstance(error, httpx2.ConnectError | httpx2.ProxyError)
    told = str(error) if connecting else ""
    return OSError(f"{host}: {told or type(error).__name__}")


async def seen_through[T](work: Coroutine[object, object, T]) -> T:
    """The result of *work*; if cancelled, first give it `_PATIENCE` seconds to end.

    A login cut off halfway would leave a session that nobody can close, and the
    creation of a token would leave a token whose ID nobody knows.
    """
    task = asyncio.create_task(work)
    try:
        _ = await asyncio.wait({task})
    except asyncio.CancelledError:
        with CancelScope(shield=True):
            _ = await asyncio.wait({task}, timeout=_PATIENCE)
            _ = task.cancel()
            _ = await asyncio.gather(task, return_exceptions=True)
        raise
    return task.result()
