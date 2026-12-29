"""`token create`: log in with a password, make an API token, and save or print it."""

import asyncio
import secrets
import sys
from collections.abc import Coroutine
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final, final, override

from pydantic import SecretStr

from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.schemas.api_token import ApiTokenId, CreateApiToken
from pyvelo.manage.tokens.asked_secrets import PASSWORD, asked_secret
from pyvelo.manage.tokens.certificate import checking
from pyvelo.manage.tokens.endings import Progress, carried_out, telling_when_stopped
from pyvelo.manage.tokens.messages import (
    VCO_FAILURES,
    CommandEndedError,
    printable,
    refusal,
    told,
    unwritten,
)
from pyvelo.manage.tokens.opening import opened
from pyvelo.manage.tokens.saved.file import (
    OpenTokenFile,
    SavedToken,
    VcoTokens,
    changing_tokens,
)
from pyvelo.manage.tokens.saved.saving import (
    Place,
    described,
    end_old,
    refuse_second,
    save_token,
    tell_waiting,
)
from pyvelo.manage.tokens.vco.calls import CertificateCheck, seen_through, signed_in
from pyvelo.manage.tokens.vco.levels import (
    Level,
    OperatorLevel,
    is_login_of,
    level_calls,
    login_level,
    revoked,
    saved_token,
    token_entry,
)
from pyvelo.manage.tokens.vco.login import LoginSession, logged_in

_REVOKE_LIMIT: Final = 5.0
"""How long the revoke of a new token is waited for after Ctrl-C."""


@dataclass(frozen=True, slots=True, kw_only=True)
class CreateOrder:
    """What the command line of `create` asks for."""

    host: str
    username: str
    operator: bool
    password_stdin: bool
    days: int
    name: str | None
    replace: bool
    printed: bool
    trust: str | None


@dataclass(slots=True)
class _NewToken:
    name: str
    id_: int | None = None
    """None as long as the VCO has not told it."""


@dataclass
class _CreationProgress(Progress):
    """What a creation did so far."""

    revoked: str | None = None
    """The name of a new token that was revoked again."""
    unused: _NewToken | None = None
    """A new token that may be in the VCO and is not in the user's hands."""

    @override
    def done(self, result: str, old: SavedToken | None = None) -> None:
        self.unused = None
        super().done(result, old)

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


def create_token(order: CreateOrder) -> int:
    """Make a token as *order* asks, and tell how that ended; the exit status."""
    progress = _CreationProgress(nothing="nothing was sent")
    return carried_out(
        lambda: _make_and_keep(order, progress), progress, only_notes=order.printed
    )


def _make_and_keep(order: CreateOrder, progress: _CreationProgress) -> None:
    if order.printed and sys.stdout is None:  # pyright: ignore[reportUnnecessaryComparison]  # it is None when the process starts with it closed
        raise refusal("--print needs standard output, and it is closed")
    host, path, certificate, _ = opened(
        order.host,
        trust=order.trust,
        changes=not order.printed,
        check=lambda host, kept: _refuse_second_operator(order, host, kept),
    )
    password = asked_secret(PASSWORD, piped=order.password_stdin)
    with (
        nullcontext()
        if order.printed
        else changing_tokens(path, waiting=tell_waiting) as file
    ):
        if file is not None:
            kept = file.tokens.kept_for(host)
            _refuse_second_operator(order, host, kept)
        creation = _Creation(order, host, certificate, file, progress)
        progress.nothing = "no token was made"
        # The lock is taken outside: waiting for it inside would hold off Ctrl-C.
        asyncio.run(
            telling_when_stopped(
                creation.run(password),
                "the session is being closed, which can take 15 seconds",
            )
        )


def _refuse_second_operator(order: CreateOrder, host: str, kept: VcoTokens) -> None:
    # The level of any other login is known only once it is open.
    if order.operator and not order.printed:
        refuse_second(host, OperatorLevel(), kept, replace=order.replace)


@final
class _Creation:
    """Makes one token with a login, and saves or prints it."""

    def __init__(
        self,
        order: CreateOrder,
        host: str,
        certificate: str | None,
        file: OpenTokenFile | None,
        progress: _CreationProgress,
    ) -> None:
        self._order = order
        self._host = host
        self._certificate = certificate
        self._verify: CertificateCheck = checking(certificate)
        self._file = file
        self._progress = progress

    async def run(self, password: SecretStr) -> None:
        order = self._order
        async with logged_in(
            self._host,
            order.username,
            password,
            operator=order.operator,
            verify=self._verify,
        ) as session:
            try:
                level = await login_level(
                    session, order.username, operator=order.operator
                )
            except VcoOperationError as error:
                raise refusal(told(error)) from error
            old = None
            if self._file is not None:
                kept = self._file.tokens.kept_for(self._host)
                refuse_second(self._host, level, kept, replace=order.replace)
                old = saved_token(kept, level)
            new = _NewToken(order.name or _default_name())
            self._progress.unused = new
            stopping = False
            try:
                token_id = await seen_through(self._made(session, level, new))
                saved = await self._fetched(session, level, token_id)
                self._hand_over(level, saved, old)
            except asyncio.CancelledError:
                stopping = True
                raise
            finally:
                take_back = self._take_back_unused(session, level)
                if stopping:
                    await self._in_time(take_back)
                else:
                    await seen_through(take_back)
            if old is not None:
                await seen_through(
                    end_old(self._host, level, old, self._progress, verify=self._verify)
                )

    async def _made(self, session: LoginSession, level: Level, new: _NewToken) -> int:
        """The new token's ID, which *new* keeps too, for when Ctrl-C ends the wait."""
        try:
            lifetime = timedelta(days=self._order.days) // timedelta(milliseconds=1)
            request = CreateApiToken(name=new.name, lifetime_ms=lifetime)
            new.id_ = (await level_calls(level).create(session, request)).id_
        except VcoOperationError as error:
            self._progress.unused = None
            raise refusal(told(error)) from error
        return new.id_

    async def _fetched(
        self, session: LoginSession, level: Level, token_id: int
    ) -> SavedToken:
        try:
            request = ApiTokenId(id_=token_id)
            fetched = await level_calls(level).download(session, request)
            return await self._checked(level, fetched.token)
        except VCO_FAILURES as error:
            raise CommandEndedError(
                1, f"the new token cannot be used: {told(error)}"
            ) from error

    def _hand_over(self, level: Level, new: SavedToken, old: SavedToken | None) -> None:
        """Save *new* in the place of *old*, or print it."""
        if self._file is None:
            _print_token(new.token)
            made = described(self._host, level, new)
            self._progress.done(f"made {made}; it is not saved")
            return
        place = Place(self._file, self._host, self._certificate)
        save_token(place, level, new, old, self._progress)

    async def _checked(self, level: Level, token: SecretStr) -> SavedToken:
        """The new token as the file keeps it, once the VCO has answered to it."""
        async with signed_in(
            self._host, token, verify=self._verify, read_only=True
        ) as sender:
            details = await sender.details()
        if not is_login_of(level, details.owner, self._order.username):
            raise CommandEndedError(
                1,
                "the new token cannot be used: the VCO names another owner than the"
                " user that logged in",
            )
        return token_entry(level, token, details, lifetime_days=self._order.days)

    async def _take_back_unused(self, session: LoginSession, level: Level) -> None:
        new = self._progress.unused
        if new is None or new.id_ is None:
            return
        revocation = await revoked(session, level, new.id_)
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


def _print_token(token: SecretStr) -> None:
    failure = unwritten(sys.stdout, f"{token.get_secret_value()}\n")
    if failure is not None:
        raise CommandEndedError(
            1, f"the token cannot be written to standard output: {failure.reason}"
        )
