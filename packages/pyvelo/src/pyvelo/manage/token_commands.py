"""The commands `python -m pyvelo.manage token …`, for the user's VCO API tokens."""

import argparse
import asyncio
import os
import secrets
import sys
from collections.abc import Coroutine
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final, final

from pydantic import SecretStr

from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.schemas.api_token import (
    ApiTokenId,
    CreateApiToken,
)
from pyvelo.manage.exit_codes import INTERRUPTED, NOT_DONE
from pyvelo.manage.token_common import (
    VCO_FAILURES,
    CommandEndedError,
    CommandParser,
    SecretiveParser,
    accepted_certificate,
    checking,
    conclude,
    note,
    piped_secret,
    refusal,
    told,
    typed_password,
    unwritten,
    vco_host,
)
from pyvelo.manage.token_file import (
    OpenTokenFile,
    OwnedToken,
    SavedToken,
    TokenFileError,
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
    token_facts,
    who_has,
    with_token,
)
from pyvelo.manage.token_login import (
    LoginLevel,
    LoginRefused,
    LoginSession,
    OperatorLogin,
    logged_in,
    login_level,
    seen_through,
)

_LONGEST_DAYS: Final = 365
_REVOKE_LIMIT: Final = 5.0
"""How long the revoke of a new token is waited for after Ctrl-C."""


def _days(text: str) -> int:
    if text.isdecimal() and 1 <= int(text) <= _LONGEST_DAYS:
        return int(text)
    raise argparse.ArgumentTypeError(f"takes a whole number from 1 to {_LONGEST_DAYS}")


def _name(text: str) -> str:
    try:
        _ = text.encode()
    except UnicodeEncodeError:
        raise argparse.ArgumentTypeError("is not UTF-8 text") from None
    if not text.strip():
        raise argparse.ArgumentTypeError("must not be empty")
    return text


def add_token_commands(parser: CommandParser) -> None:
    """Give *parser*, of `token`, its commands."""
    parser.hides_typing = True
    commands = parser.add_subparsers(
        dest="token_command", required=True, parser_class=SecretiveParser
    )
    create = commands.add_parser(
        "create",
        help="log in with a password, make an API token and save it",
        allow_abbrev=False,
    )
    create.add_argument("host", metavar="HOST", help="the VCO's name, without https://")
    create.add_argument("--username", metavar="USER", required=True)
    create.add_argument(
        "--operator", action="store_true", help="the user is an operator's"
    )
    create.add_argument(
        "--password-stdin",
        action="store_true",
        help="read the password from standard input instead of asking for it",
    )
    create.add_argument(
        "--days", type=_days, default=30, help="how long the token works (default 30)"
    )
    create.add_argument("--name", type=_name, help="the token's name in the VCO")
    ends = create.add_mutually_exclusive_group()
    ends.add_argument(
        "--replace",
        action="store_true",
        help="revoke the token saved for the same operator, MSP or enterprise",
    )
    ends.add_argument(
        "--print",
        dest="printed",
        action="store_true",
        help="write the token to standard output and do not save it",
    )
    create.add_argument(
        "--trust-certificate",
        metavar="FINGERPRINT",
        help="accept the certificate with this SHA-256 fingerprint, and no other",
    )


def run_token_command(args: argparse.Namespace) -> int:
    """Run the token command of *args*; the exit status."""
    order = _Order(
        host=args.host,
        username=args.username,
        operator=args.operator,
        password_stdin=args.password_stdin,
        days=args.days,
        name=args.name,
        replace=args.replace,
        printed=args.printed,
        trust=args.trust_certificate,
    )
    return _create(order)


@dataclass(frozen=True, slots=True, kw_only=True)
class _Order:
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


@dataclass(slots=True)
class _Progress:
    """What a creation did so far; it is told however the command ends."""

    login_sent: bool = False
    result: str | None = None
    revoked: str | None = None
    """The name of a new token that was revoked again."""
    unused: _NewToken | None = None
    """A new token that may be in the VCO and is not in the user's hands."""
    replaced: SavedToken | None = None
    """An old token that is out of the file and may still work."""
    not_revoked: str | None = None
    """Why the revoke of whichever of the two is left failed, if it was tried."""

    def lines(self) -> list[str]:
        lines: list[str] = []
        if self.result is not None:
            lines.append(self.result)
        if self.revoked is not None:
            lines.append(f'the new token "{self.revoked}" was revoked')
        by_hand = "revoke it in the VCO's web interface"
        if self.not_revoked is not None:
            reason = " ".join(self.not_revoked.split())
            by_hand += f"; the command could not: {reason}"
        if self.unused is not None:
            lines.append(
                f'the new token "{self.unused.name}" may be in the VCO, and is not'
                f" saved: {by_hand}"
            )
        if self.replaced is not None:
            old = self.replaced
            lines.append(
                f"the old token (ID {old.token_id}, made for {old.user}, valid until"
                f" {old.expires.date()}) may still work: {by_hand}"
            )
        return lines

    @property
    def something_left(self) -> bool:
        return self.unused is not None or self.replaced is not None


def _create(order: _Order) -> int:
    progress = _Progress()
    status, lines = 0, list[str]()
    try:
        _make_and_keep(order, progress)
    except KeyboardInterrupt:
        nothing = "no token was made" if progress.login_sent else "nothing was sent"
        done = "\n".join(progress.lines() or [nothing])
        note(f"stopped: {done}\n")
        return INTERRUPTED
    except CommandEndedError as ended:
        status, lines = ended.status, [str(ended)]
    except (LoginRefused, TokenFileError) as error:
        ended = refusal(str(error))
        status, lines = ended.status, [str(ended)]
    except VCO_FAILURES as error:
        status, lines = 1, [told(error)]
    if progress.something_left:
        status = NOT_DONE
    lines += progress.lines()
    tell = note if order.printed or status == 1 else conclude
    tell("".join(f"{line}\n" for line in lines))
    return status


def _make_and_keep(order: _Order, progress: _Progress) -> None:
    if order.printed and sys.stdout is None:  # pyright: ignore[reportUnnecessaryComparison]  # it is None when the process starts with it closed
        raise refusal("--print needs standard output, and it is closed")
    host = vco_host(order.host)
    path = tokens_path(os.environ)
    if not order.printed:
        prove_changeable(path)
    kept = read_tokens(path).kept_for(host)
    _refuse_second_operator(order, host, kept)
    certificate = accepted_certificate(host, saved=kept.certificate, given=order.trust)
    password = piped_secret("password") if order.password_stdin else typed_password()
    with (
        nullcontext()
        if order.printed
        else changing_tokens(path, waiting=_waiting) as file
    ):
        if file is not None:
            kept = file.tokens.kept_for(host)
            _refuse_second_operator(order, host, kept)
        creation = _Creation(order, host, certificate, file, progress)
        progress.login_sent = True
        # The lock is taken outside: waiting for it inside would hold off Ctrl-C.
        asyncio.run(_closing_when_stopped(creation.run(password)))


def _waiting() -> None:
    note("another token command is changing the tokens file; waiting for it\n")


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


def _refuse_second_operator(order: _Order, host: str, kept: VcoTokens) -> None:
    # The level of any other login is known only once it is open.
    if order.operator and not order.printed:
        _refuse_second(order, host, OperatorLogin(), kept)


def _refuse_second(
    order: _Order, host: str, level: LoginLevel, kept: VcoTokens
) -> None:
    saved = saved_token(kept, level)
    if saved is not None and not order.replace:
        raise refusal(
            f"a token for {who_has(level, saved.user)} on {host} is saved already; to"
            " revoke it and save a new one, run the command again with --replace"
        )


@final
class _Creation:
    """Makes one token with a login, and saves or prints it."""

    def __init__(
        self,
        order: _Order,
        host: str,
        certificate: str | None,
        file: OpenTokenFile | None,
        progress: _Progress,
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
                _refuse_second(order, self._host, level, kept)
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
                await seen_through(self._end_old(session, level, old))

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
            return await self._checked(level, token_id, fetched.token)
        except VCO_FAILURES as error:
            raise CommandEndedError(
                1, f"the new token cannot be used: {told(error)}"
            ) from error

    def _hand_over(
        self, level: LoginLevel, new: SavedToken, old: SavedToken | None
    ) -> None:
        """Save *new* in the place of *old*, or print it."""
        made = f"a token for {who_has(level, new.user)} on {self._host}"
        until = f"valid until {new.expires.date()}"
        if self._file is None:
            _print_token(new.token)
            self._progress.unused = None
            self._progress.result = f"made {made}, {until}; it is not saved"
            return
        kept = with_token(self._file.tokens.kept_for(self._host), level, new)
        kept = kept.model_copy(update={"certificate": self._certificate})
        failure = None
        try:
            self._file.save(self._file.tokens.with_vco(self._host, kept))
        except TokenFileError as error:
            failure = error
        # A save can fail although the new file is in place.
        in_file = saved_token(self._file.tokens.kept_for(self._host), level) == new
        if in_file:
            self._progress.unused = None
            self._progress.replaced = old
            self._progress.result = f"saved {made}, {until}"
        if failure is not None:
            raise CommandEndedError(NOT_DONE if in_file else 1, str(failure))

    async def _checked(
        self, level: LoginLevel, token_id: int, token: SecretStr
    ) -> SavedToken:
        """The new token as the file keeps it, once the VCO has answered to it."""
        details = await token_facts(self._host, token, self._certificate)
        owner = details.owner
        if not is_login_of(level, owner, self._order.username):
            raise CommandEndedError(
                1,
                "the new token cannot be used: the VCO names another owner than the"
                " user that logged in",
            )
        saved = SavedToken(
            token=token,
            token_id=token_id,
            user=owner.username,
            user_id=owner.user_id,
            expires=details.expires,
            lifetime_days=self._order.days,
        )
        if isinstance(level, OperatorLogin):
            return saved
        return OwnedToken.model_validate({**dict(saved), "name": level.name})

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

    async def _end_old(
        self, session: LoginSession, level: LoginLevel, old: SavedToken
    ) -> None:
        failure = await revoke_failure(session, level, old.token_id)
        self._progress.not_revoked = failure
        if failure is None:
            self._progress.replaced = None


def _default_name() -> str:
    # The VCO never gives out a name twice at one level.
    return f"pyvelo {datetime.now(UTC).date()} {secrets.token_hex(3)}"


def _print_token(token: SecretStr) -> None:
    failure = unwritten(sys.stdout, f"{token.get_secret_value()}\n")
    if failure is not None:
        raise CommandEndedError(
            1, f"the token cannot be written to standard output: {failure}"
        )
