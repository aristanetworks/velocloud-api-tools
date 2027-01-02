"""Sending a call whose answer may not be usable, though the VCO may have done it."""

from typing import Protocol

from pyvelo.client.endpoints import reading_answer


class _Endpoint(Protocol):
    @property
    def method(self) -> str: ...


class _Bound[Request, Result](Protocol):
    @property
    def endpoint(self) -> _Endpoint: ...

    async def send(self, request: Request) -> Result: ...


async def answer_of[Request, Result](
    call: _Bound[Request, Result], request: Request
) -> Result:
    """*call*'s answer to *request*; `VcoUnconfirmedError` if null or unreadable."""
    method = call.endpoint.method
    with reading_answer(method, method):
        return await call.send(request)
