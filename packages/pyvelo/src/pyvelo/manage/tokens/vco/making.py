"""Making an API token in the VCO: create, fetch, check, hand over, end the old one."""

import asyncio
import secrets
import sys
from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final, final, override

from pydantic import SecretStr

from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.schemas.api_token import ApiTokenId, CreateApiToken
from pyvelo.manage.tokens.endings import Progress
from pyvelo.manage.tokens.messages import (
    VCO_FAILURES,
    CommandEndedError,
    printable,
    refusal,
    told,
    unwritten,
)
from pyvelo.manage.tokens.saved.file import SavedToken
from pyvelo.manage.tokens.saved.saving import end_old
from pyvelo.manage.tokens.vco.calls import (
    CertificateCheck,
    Sender,
    seen_through,
    signed_in,
)
from pyvelo.manage.tokens.vco.levels import (
    Level,
    is_login_of,
    level_calls,
    revoked,
    token_entry,
)

_REVOKE_LIMIT: Final = 5.0
"""How long the revoke of a new token is waited for after Ctrl-C."""


@dataclass(frozen=True, slots=True, kw_only=True)
class TokenOrder:
    """Which token to make."""

    level: Level
    username: str
    """The user it is made for."""
    user_is: str
    """Who that user is, for the error when the VCO names another one."""
    days: int
    name: str | None = None
    """None for a name of its own."""
    refused: Callable[[VcoOperationError], str] = told
    """What is told when the VCO refuses to make it."""


@dataclass(slots=True)
class _NewToken:
    name: str
    id_: int | None = None
    """None as long as the VCO has not told it."""


@dataclass
class CreationProgress(Progress):
    """What a creation did so far."""

    revoked: str | None = None
    """The name of a new token that was revoked again."""
    unused: _NewToken | None = None
    """A new token that may be in the VCO and is not in the user's hands."""

    @override
    def done(self, result: str) -> None:
        self.unused = None
        super().done(result)

    @override
    def lines(self) -> list[str]:
        lines: list[str] = []
        if self.revoked is not None:
            lines.append(f"{self.new_token} was revoked")
        if self.unused is not None:
            lines.append(
                f"{self.new_token} may be in the VCO, and is not saved:"
                f" {self.by_hand()}"
            )
        return [*lines, *super().lines()]

    @property
    @override
    def new_token(self) -> str:
        name = self.revoked if self.unused is None else self.unused.name
        return (
            super().new_token if name is None else f'the new token "{printable(name)}"'
        )

    @property
    @override
    def something_left(self) -> bool:
        return self.unused is not None or super().something_left


@final
class TokenMaker:
    """Makes one token on a VCO, and puts it in the place of an old one."""

    def __init__(
        self,
        host: str,
        order: TokenOrder,
        progress: CreationProgress,
        *,
        verify: CertificateCheck,
    ) -> None:
        """Make what *order* asks for on *host*; *progress* keeps how far that is."""
        self._host = host
        self._order = order
        self._progress = progress
        self._verify: CertificateCheck = verify

    async def make(
        self, sender: Sender, hand_over: Callable[[SavedToken], None]
    ) -> None:
        """Make the token with *sender*, *hand_over* it, then end the old one.

        *hand_over* calls `Progress.done` once the token is in the user's hands. A token
        that did not get there is revoked with *sender*.
        """
        new = _NewToken(self._order.name or _default_name())
        self._progress.unused = new
        stopping = False
        try:
            token_id = await seen_through(self._made(sender, new))
            hand_over(await self._fetched(sender, token_id))
        except asyncio.CancelledError:
            stopping = True
            raise
        finally:
            take_back = self._take_back_unused(sender)
            if stopping:
                await self._in_time(take_back)
            else:
                await seen_through(take_back)
        old = self._progress.old
        if old is not None:
            level = self._order.level
            await seen_through(
                end_old(self._host, level, old, self._progress, verify=self._verify)
            )

    async def _made(self, sender: Sender, new: _NewToken) -> int:
        """The new token's ID, which *new* keeps too, for when Ctrl-C ends the wait."""
        try:
            lifetime = timedelta(days=self._order.days) // timedelta(milliseconds=1)
            request = CreateApiToken(name=new.name, lifetime_ms=lifetime)
            created = await level_calls(self._order.level).create(sender, request)
            new.id_ = created.id_
        except VcoOperationError as error:
            self._progress.unused = None
            raise refusal(self._order.refused(error)) from error
        return new.id_

    async def _fetched(self, sender: Sender, token_id: int) -> SavedToken:
        try:
            request = ApiTokenId(id_=token_id)
            fetched = await level_calls(self._order.level).download(sender, request)
            return await self._checked(fetched.token)
        except VCO_FAILURES as error:
            raise CommandEndedError(
                1, f"the new token cannot be used: {told(error)}"
            ) from error

    async def _checked(self, token: SecretStr) -> SavedToken:
        """The new token as the file keeps it, once the VCO has answered to it."""
        order = self._order
        async with signed_in(
            self._host, token, verify=self._verify, read_only=True
        ) as sender:
            details = await sender.details()
        if not is_login_of(order.level, details.owner, order.username):
            raise CommandEndedError(
                1,
                "the new token cannot be used: the VCO names another owner than"
                f" {order.user_is}",
            )
        return token_entry(order.level, token, details, lifetime_days=order.days)

    async def _take_back_unused(self, sender: Sender) -> None:
        new = self._progress.unused
        if new is None or new.id_ is None:
            return
        revocation = await revoked(sender, self._order.level, new.id_)
        self._progress.not_revoked = revocation.failure
        if self._progress.not_revoked is None:
            self._progress.unused = None
            self._progress.revoked = new.name

    async def _in_time(self, revoke: Coroutine[object, object, None]) -> None:
        try:
            async with asyncio.timeout(_REVOKE_LIMIT):
                await revoke
        except TimeoutError:
            self._progress.not_revoked = "no answer in time"


def _default_name() -> str:
    # The VCO never gives out a name twice at one level.
    return f"pyvelo {datetime.now(UTC).date()} {secrets.token_hex(3)}"


def refuse_closed_output() -> None:
    """Refuse `--print` when there is no standard output."""
    if sys.stdout is None:  # pyright: ignore[reportUnnecessaryComparison]  # it is None when the process starts with it closed
        raise refusal("--print needs standard output, and it is closed")


def print_token(token: SecretStr) -> None:
    """Write *token* to standard output; raises `CommandEndedError` if that fails."""
    failure = unwritten(sys.stdout, f"{token.get_secret_value()}\n")
    if failure is not None:
        raise CommandEndedError(
            1, f"the token cannot be written to standard output: {failure.reason}"
        )
