"""A login with a user name and password, for the calls that make API tokens."""

import asyncio
import json
import logging
from collections.abc import AsyncGenerator, Generator
from contextlib import asynccontextmanager, contextmanager
from threading import Lock
from typing import Final, final

import httpx2
from anyio import CancelScope
from pydantic import BaseModel, SecretStr, ValidationError

from pyvelo.client.endpoints import Call
from pyvelo.client.exceptions import VcoHttpError
from pyvelo.client.protocol import check_rpc_result, guard_tls_handshake
from pyvelo.core import JsonRpcRequest, JsonRpcResponse, VcoModel
from pyvelo.core.json import Json, dig
from pyvelo.manage.tokens.messages import printable
from pyvelo.manage.tokens.vco.calls import (
    CertificateCheck,
    UnreadableAnswerError,
    connection_error,
    seen_through,
)

logger = logging.getLogger(__name__)

_TIMEOUT: Final = 60.0
_LOGOUT_LIMIT: Final = 5.0
_SESSION_COOKIE: Final = "velocloud.session"


@final
class _WireLog:
    """Keeps httpcore2 from logging, at DEBUG, the headers that carry the cookie.

    A level that is set on a logger below `httpcore2` is not touched.
    """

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


@final
class LoginSession:
    """An open login; `logged_in` makes it."""

    def __init__(self, client: httpx2.AsyncClient) -> None:
        """Send with *client*, which holds the session's cookie."""
        self._client = client

    async def send[Req: VcoModel, Res: BaseModel](
        self, call: Call[..., Req, Res], request: Req
    ) -> Res:
        """The result of *call*, sent once; its errors are those of `Sender.send`."""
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
    verify: CertificateCheck,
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
        told = (
            printable(message)
            if isinstance(message, str)
            else "The VCO refused the login"
        )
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
