"""Secret providers that reach outside the process."""

import asyncio
from collections.abc import Sequence
from typing import final

from pyvelo.engine.secrets import ProviderFailed


@final
class CommandProvider:
    """Answers a secret from a command run with the key as its last argument."""

    __slots__ = ("_argv", "_timeout")

    def __init__(self, argv: Sequence[str], *, timeout: float = 30.0) -> None:
        """Run *argv* plus the key, giving up after *timeout* seconds."""
        self._argv = tuple(argv)
        self._timeout = timeout

    async def value(self, key: str) -> str | None:
        """The command's output for *key*, less one final newline."""
        try:
            proc = await asyncio.create_subprocess_exec(
                *self._argv,
                key,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
        except (OSError, ValueError):
            raise ProviderFailed(key) from None
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), self._timeout)
        except TimeoutError:
            raise ProviderFailed(key) from None
        finally:
            if proc.returncode is None:
                proc.kill()
                _ = await proc.wait()
        if proc.returncode != 0:
            raise ProviderFailed(key, proc.returncode)
        try:
            text = out.decode("utf-8")
        except UnicodeDecodeError:
            text = None
        if text is None:
            raise ProviderFailed(key)
        return text.removesuffix("\n")
