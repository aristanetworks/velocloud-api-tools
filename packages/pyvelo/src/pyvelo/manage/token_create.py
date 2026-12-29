"""`token create`: log in with a password, make an API token, and save or print it."""

import asyncio
import os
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
from pyvelo.manage.token_common import (
    PASSWORD,
    VCO_FAILURES,
    CommandEndedError,
    accepted_certificate,
    asked_secret,
    checking,
    note,
    refusal,
    told,
    unwritten,
    vco_host,
)
from pyvelo.manage.token_file import (
    OpenTokenFile,
    SavedToken,
    VcoTokens,
    changing_tokens,
    prove_changeable,
    read_tokens,
    tokens_path,
)
from pyvelo.manage.token_levels import (
    is_login_of,
    level_calls,
    revoke_failure,
    saved_token,
    signed_in,
    token_entry,
)
from pyvelo.manage.token_login import (
    LoginLevel,
    LoginSession,
    OperatorLogin,
    logged_in,
    login_level,
    seen_through,
)
from pyvelo.manage.token_saving import (
    Place,
    Progress,
    carried_out,
    described,
    end_old,
    refuse_second,
    save_token,
    tell_waiting,
)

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
    def lines(self) -> list[str]:
        lines: list[str] = []
        if self.revoked is not None:
            lines.append(f'the new token "{self.revoked}" was revoked')
        if self.unused is not None:
            lines.append(
                f'the new token "{self.unused.name}" may be in the VCO, and is not'
                f" saved: {self.by_hand()}"
            )
        return [*lines, *super().lines()]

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
    host = vco_host(order.host)
    path = tokens_path(os.environ)
    if not order.printed:
        prove_changeable(path)
    kept = read_tokens(path).kept_for(host)
    _refuse_second_operator(order, host, kept)
    certificate = accepted_certificate(host, saved=kept.certificate, given=order.trust)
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
        asyncio.run(_closing_when_stopped(creation.run(password)))


async def _closing_when_stopped(work: Coroutine[object, object, None]) -> None:
    """Run *work*; when Ctrl-C stops it, say at once that its end can take a while."""
    task = asyncio.create_task(work)
    try:
        _ = await asyncio.wait({task})
    except asyncio.CancelledError:
        note("stopping: the session is being closed, which can take 15 seconds\n")
        _ = task.cancel()
        _ = await asyncio.gather(task, return_exceptions=True)
        raise
    task.result()


def _refuse_second_operator(order: CreateOrder, host: str, kept: VcoTokens) -> None:
    # The level of any other login is known only once it is open.
    if order.operator and not order.printed:
        refuse_second(host, OperatorLogin(), kept, replace=order.replace)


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
        self._file = file
        self._progress = progress

    async def run(self, password: SecretStr) -> None:
        order = self._order
        async with logged_in(
            self._host,
            order.username,
            password,
            operator=order.operator,
            verify=checking(self._certificate),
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
                await seen_through(end_old(session, level, old, self._progress))

    async def _made(
        self, session: LoginSession, level: LoginLevel, new: _NewToken
    ) -> int:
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
        self, session: LoginSession, level: LoginLevel, token_id: int
    ) -> SavedToken:
        try:
            request = ApiTokenId(id_=token_id)
            fetched = await level_calls(level).download(session, request)
            return await self._checked(level, fetched.token)
        except VCO_FAILURES as error:
            raise CommandEndedError(
                1, f"the new token cannot be used: {told(error)}"
            ) from error

    def _hand_over(
        self, level: LoginLevel, new: SavedToken, old: SavedToken | None
    ) -> None:
        """Save *new* in the place of *old*, or print it."""
        if self._file is None:
            _print_token(new.token)
            self._progress.unused = None
            made = described(self._host, level, new)
            self._progress.result = f"made {made}; it is not saved"
            return
        try:
            place = Place(self._file, self._host, self._certificate)
            save_token(place, level, new, old, self._progress)
        finally:
            if self._progress.result is not None:
                self._progress.unused = None

    async def _checked(self, level: LoginLevel, token: SecretStr) -> SavedToken:
        """The new token as the file keeps it, once the VCO has answered to it."""
        async with signed_in(
            self._host, token, self._certificate, read_only=True
        ) as sender:
            details = await sender.details()
        if not is_login_of(level, details.owner, self._order.username):
            raise CommandEndedError(
                1,
                "the new token cannot be used: the VCO names another owner than the"
                " user that logged in",
            )
        return token_entry(level, token, details, lifetime_days=self._order.days)

    async def _take_back_unused(self, session: LoginSession, level: LoginLevel) -> None:
        new = self._progress.unused
        if new is None or new.id_ is None:
            return
        self._progress.not_revoked = await revoke_failure(session, level, new.id_)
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
            1, f"the token cannot be written to standard output: {failure}"
        )
