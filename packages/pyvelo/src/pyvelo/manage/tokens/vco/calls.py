"""Sending calls to a VCO, whatever signs them, with errors that hold no secret."""

import asyncio
import ssl
from collections.abc import AsyncGenerator, Awaitable, Coroutine
from contextlib import asynccontextmanager
from typing import Final, Literal, Protocol, final

import httpx2
from anyio import CancelScope
from pydantic import BaseModel, SecretStr, ValidationError

from pyvelo.client import VcoClient
from pyvelo.client.endpoints import Call
from pyvelo.client.token_owner import ApiTokenDetails, token_details
from pyvelo.core import VcoModel

_PATIENCE: Final = 5.0
"""How long a cancelled call is still waited for."""


type CertificateCheck = Literal[True] | ssl.SSLContext
"""How the certificate of a VCO is checked: normally, or with a context of its own."""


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
        """The result of *call*.

        Raises `VcoOperationError` when the VCO refused it. After any other error it may
        have worked: `VcoEmptyResultError`, `VcoHttpError`, `UnreadableAnswerError`, and
        `OSError` when no answer came.
        """
        ...


@final
class TokenSession:
    """Sends calls with an API token; `signed_in` makes it."""

    def __init__(self, host: str, client: VcoClient) -> None:
        """Send to *host* with *client*."""
        self._host = host
        self._client = client

    async def send[Req: VcoModel, Res: BaseModel](
        self, call: Call[..., Req, Res], request: Req
    ) -> Res:
        """The result of *call*; its errors are those of `Sender.send`."""
        try:
            return await self._reached(call.unscoped(self._client, request))
        except ValidationError:
            pass
        # Raised outside the handler: the validation error holds the whole answer.
        raise UnreadableAnswerError(call.method)

    async def details(self) -> ApiTokenDetails:
        """What the VCO tells about the token itself.

        Raises `VcoError`, `OSError`, or `ValidationError` for an unreadable answer.
        """
        return await self._reached(token_details(self._client))

    async def _reached[T](self, answer: Awaitable[T]) -> T:
        try:
            return await answer
        except httpx2.RequestError as error:
            failure = connection_error(self._host, error)
        # Raised outside the handler: httpx2's error holds the request with the token.
        raise failure


@asynccontextmanager
async def signed_in(
    host: str,
    token: SecretStr,
    *,
    verify: CertificateCheck,
    read_only: bool,
) -> AsyncGenerator[TokenSession]:
    """Send calls to *host* with *token*.

    Raises `VcoCredentialsError` when it has a character that cannot be sent.
    """
    async with VcoClient(
        host,
        token.get_secret_value(),
        verify_ssl=verify,
        read_only=read_only,
    ) as client:
        yield TokenSession(host, client)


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
