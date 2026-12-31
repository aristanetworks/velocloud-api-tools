import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import AbstractContextManager, asynccontextmanager
from unittest.mock import AsyncMock, patch

import httpx2


def mock_session(
    session: Callable[[str], AsyncGenerator[AsyncMock]],
) -> AbstractContextManager[object]:
    return patch.object(
        httpx2.AsyncClient, "websocket", staticmethod(asynccontextmanager(session))
    )


def messages_after_token() -> Callable[[], Awaitable[str]]:
    initial = True

    async def receive() -> str:
        nonlocal initial
        if initial:
            initial = False
            return '{"token":"test-token"}'
        await asyncio.Event().wait()
        raise AssertionError

    return receive
