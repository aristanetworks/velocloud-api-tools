"""Sending calls to a VCO, whatever signs them, with errors that hold no secret."""

import asyncio
import ssl
from collections.abc import AsyncGenerator, Awaitable, Callable, Coroutine
from contextlib import asynccontextmanager
from typing import Final, Literal, Protocol, final

import httpx2
from anyio import CancelScope
from pydantic import BaseModel, SecretStr, ValidationError

from pyvelo.client import VcoClient
from pyvelo.client.connection_errors import connection_error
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
    """Sends calls to one VCO, signed with a login's session or with an API token.

    Raises `VcoEmptyResultError`, `VcoHttpError`, `UnreadableAnswerError` or `OSError`.
    """

    async def send[Req: VcoModel, Res: BaseModel](
        self, call: Call[..., Req, Res], request: Req
    ) -> Res:
        """The result of *call*.

        Raises `VcoOperationError` if it was refused; after others it may have worked.
        """
        ...


async def reached[T](host: str, answer: Awaitable[T]) -> T:
    """The *answer* of *host*; raises an `OSError` when no whole answer came."""
    try:
        return await answer
    except httpx2.RequestError as error:
        failure = connection_error(host, error)
    # Raised outside the handler: httpx2's error holds the request with the token.
    raise failure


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
            return await reached(self._host, call.unscoped(self._client, request))
        except ValidationError:
            pass
        # Raised outside the handler: the validation error holds the whole answer.
        raise UnreadableAnswerError(call.method)

    async def details(self) -> ApiTokenDetails:
        """What the VCO tells about the token itself.

        Raises `VcoError`, `OSError`, or `ValidationError` for an unreadable answer.
        """
        return await reached(self._host, token_details(self._client))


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


async def ended_in_order[T](
    work: Coroutine[object, object, T],
    *,
    patience: float = 0,
    stopping: Callable[[], None] | None = None,
) -> T:
    """The result of *work*; if cancelled, it is cancelled too and waited for.

    *stopping* is called first, and *work* gets *patience* seconds to end by itself.
    """
    task = asyncio.create_task(work)
    try:
        _ = await asyncio.wait({task})
    except asyncio.CancelledError:
        if stopping is not None:
            stopping()
        with CancelScope(shield=True):
            if patience:
                _ = await asyncio.wait({task}, timeout=patience)
            _ = task.cancel()
            _ = await asyncio.gather(task, return_exceptions=True)
        raise
    return task.result()


async def seen_through[T](work: Coroutine[object, object, T]) -> T:
    """The result of *work*; if cancelled, first give it `_PATIENCE` seconds to end."""
    # Cut off halfway, a login leaves a session that nobody can close, and a creation
    # a token whose ID nobody knows.
    return await ended_in_order(work, patience=_PATIENCE)
