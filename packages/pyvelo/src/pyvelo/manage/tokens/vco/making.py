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
from pyvelo.manage.exit_codes import FAILED
from pyvelo.manage.printable import printable
from pyvelo.manage.tokens.endings import Progress
from pyvelo.manage.tokens.messages import (
    VCO_FAILURES,
    CommandEndedError,
    refusal,
    told,
    unwritten,
)
from pyvelo.manage.tokens.saved.file import SavedToken
from pyvelo.manage.tokens.vco.calls import (
    CertificateCheck,
    Sender,
    seen_through,
    signed_in,
)
from pyvelo.manage.tokens.vco.levels import (
    Entry,
    Level,
    is_login_of,
    level_calls,
    token_entry,
)
from pyvelo.manage.tokens.vco.revoking import (
    end_old,
    keep_end_of_old,
    revoked,
    revoked_own,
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


@dataclass
class CreationProgress(Progress):
    """What a creation did so far."""

    renews: bool = False
    """Whether the old token makes the new one, so that it worked at the start."""
    name: str = ""
    """The name of the new token; empty until the VCO is asked to make it."""
    token_id: int | None = None
    """Its ID; None as long as the VCO has not told it."""
    unused: bool = False
    """Whether it may be in the VCO and is not in the user's hands."""
    revoked: bool = False
    """Whether it was revoked again."""

    @override
    def done(self, result: str) -> None:
        self.unused = False
        super().done(result)

    @override
    def lines(self) -> list[str]:
        lines: list[str] = []
        if self.revoked:
            lines.append(f"{self.new_token} was revoked")
        if self.unused:
            lines.append(
                f"{self.new_token} may be in the VCO, and is not saved:"
                f" {self.by_hand()}"
            )
        return [*lines, *super().lines()]

    @override
    def about_ended(self, old: SavedToken) -> list[str]:
        if not self.renews:
            return super().about_ended(old)
        if not self.ended_before:
            return []
        second = (
            "the old token stopped working during the renewal: if another command"
            " renewed it too, the VCO has a second new token beside"
            f' "{printable(self.name)}"; look for it in the VCO\'s web interface'
        )
        return [second]

    @property
    @override
    def new_token(self) -> str:
        if not self.name:
            return super().new_token
        return f'the new token "{printable(self.name)}"'

    @property
    @override
    def something_left(self) -> bool:
        ended_by_another = self.renews and self.ended_before
        return self.unused or ended_by_another or super().something_left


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

    async def make(self, sender: Sender, hand_over: Callable[[Entry], None]) -> None:
        """Make the token with *sender*, *hand_over* it, then end the old one.

        *hand_over* calls `Progress.done`; without that, the new token is revoked.
        """
        name = self._progress.name = self._order.name or _default_name()
        self._progress.unused = True
        stopping = False
        try:
            token_id = await seen_through(self._made(sender, name))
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
            await seen_through(self._end(old, sender))

    async def _end(self, old: SavedToken, sender: Sender) -> None:
        level, progress = self._order.level, self._progress
        if progress.renews:
            # *sender* sends with the old token, whose ID the VCO has just told.
            revocation = await revoked_own(sender, level, old.token_id)
            keep_end_of_old(revocation, old, progress)
        else:
            await end_old(self._host, level, old, progress, verify=self._verify)

    async def _made(self, sender: Sender, name: str) -> int:
        """The new token's ID, kept as progress too, for when Ctrl-C ends the wait."""
        try:
            lifetime = timedelta(days=self._order.days) // timedelta(milliseconds=1)
            request = CreateApiToken(name=name, lifetime_ms=lifetime)
            created = await level_calls(self._order.level).create(sender, request)
        except VcoOperationError as error:
            self._progress.unused = False
            raise refusal(self._order.refused(error)) from error
        self._progress.token_id = created.id_
        return created.id_

    async def _fetched(self, sender: Sender, token_id: int) -> Entry:
        try:
            request = ApiTokenId(id_=token_id)
            fetched = await level_calls(self._order.level).download(sender, request)
            return await self._checked(fetched.token, token_id)
        except VCO_FAILURES as error:
            raise CommandEndedError(
                FAILED, f"the new token cannot be used: {told(error)}"
            ) from error

    async def _checked(self, token: SecretStr, token_id: int) -> Entry:
        """The new token as the file keeps it, once the VCO has answered to it.

        Refuses any other than the one with *token_id*, such as the old one.
        """
        order = self._order
        async with signed_in(
            self._host, token, verify=self._verify, read_only=True
        ) as sender:
            details = await sender.details()
        if details.token_id != token_id:
            raise CommandEndedError(
                FAILED, "the new token cannot be used: the VCO handed out another one"
            )
        if not is_login_of(order.level, details.owner, order.username):
            raise CommandEndedError(
                FAILED,
                "the new token cannot be used: the VCO names another owner than"
                f" {order.user_is}",
            )
        return token_entry(order.level, token, details, lifetime_days=order.days)

    async def _take_back_unused(self, sender: Sender) -> None:
        token_id = self._progress.token_id
        if not self._progress.unused or token_id is None:
            return
        revocation = await revoked(sender, self._order.level, token_id)
        self._progress.not_revoked = revocation.failure
        if self._progress.not_revoked is None:
            self._progress.unused = False
            self._progress.revoked = True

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
            FAILED, f"the token cannot be written to standard output: {failure.reason}"
        )
