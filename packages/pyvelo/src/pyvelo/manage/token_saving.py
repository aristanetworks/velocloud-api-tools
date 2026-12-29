"""How the commands that save a token save it, end the old one, and tell how it went."""

import asyncio
from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from typing import NamedTuple

from pyvelo.manage.exit_codes import INTERRUPTED, NOT_DONE
from pyvelo.manage.token_common import (
    VCO_FAILURES,
    CommandEndedError,
    conclude,
    note,
    printable,
    refusal,
    told,
)
from pyvelo.manage.token_file import (
    OpenTokenFile,
    SavedToken,
    TokenFileError,
    VcoTokens,
)
from pyvelo.manage.token_levels import revoked, saved_token, who_has, with_token
from pyvelo.manage.token_login import LoginLevel, LoginRefused, Sender


@dataclass
class Progress:
    """What a command did so far; it is told however the command ends."""

    nothing: str
    """What is told when the command is stopped and there is nothing else to tell."""
    unsaved: str | None = None
    """What is told beside a failure, as long as nothing was saved."""
    result: str | None = None
    replaced: SavedToken | None = None
    """An old token that is out of the file and may still work."""
    ended: SavedToken | None = None
    """The old token once it is revoked."""
    not_revoked: str | None = None
    """Why the revoke of the token that is left failed, if it was tried."""

    def lines(self) -> list[str]:
        """What there is to tell, one sentence a line."""
        lines = [] if self.result is None else [self.result]
        if self.replaced is not None:
            until = f", valid until {self.replaced.expires.date()}"
            old = _old(self.replaced, until)
            lines.append(f"{old} may still work: {self.by_hand()}")
        if self.ended is not None:
            lines.append(f"{_old(self.ended)} was revoked")
        return lines

    def done(self, result: str, old: SavedToken | None = None) -> None:
        """Keep that the token is in the user's hands, and *old* left to revoke."""
        self.result = result
        self.replaced = old

    def by_hand(self) -> str:
        """What the user does about the token that is left."""
        by_hand = "revoke it in the VCO's web interface"
        if self.not_revoked is None:
            return by_hand
        return f"{by_hand}; the command could not: {' '.join(self.not_revoked.split())}"

    @property
    def something_left(self) -> bool:
        """Whether a token is left that the user has to revoke."""
        return self.replaced is not None


def _old(token: SavedToken, more: str = "") -> str:
    user = printable(token.user)
    return f"the old token (ID {token.token_id}, made for {user}{more})"


def carried_out(
    work: Callable[[], None], progress: Progress, *, only_notes: bool = False
) -> int:
    """Do *work*, which keeps *progress*, and tell how it ended; the exit status.

    With *only_notes* nothing is told on standard output.
    """
    status, lines = 0, list[str]()
    try:
        work()
    except KeyboardInterrupt:
        done = "\n".join(progress.lines() or [progress.nothing])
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
    if status == 1 and progress.result is None and progress.unsaved is not None:
        lines.append(progress.unsaved)
    tell = note if only_notes or status == 1 else conclude
    if lines:
        tell("".join(f"{line}\n" for line in lines))
    return status


async def telling_when_stopped(
    work: Coroutine[object, object, None], waiting: str
) -> None:
    """Run *work*; when Ctrl-C stops it, say at once what its end is *waiting* for."""
    task = asyncio.create_task(work)
    try:
        _ = await asyncio.wait({task})
    except asyncio.CancelledError:
        note(f"stopping: {waiting}\n")
        _ = task.cancel()
        _ = await asyncio.gather(task, return_exceptions=True)
        raise
    task.result()


def tell_waiting() -> None:
    """Say that the lock of the tokens file is waited for."""
    note("another token command is changing the tokens file; waiting for it\n")


def refuse_second(
    host: str, level: LoginLevel, kept: VcoTokens, *, replace: bool
) -> None:
    """Refuse a token beside the one *kept* at *level*, unless it is to *replace* it."""
    saved = saved_token(kept, level)
    if saved is not None and not replace:
        raise refusal(
            f"a token for {who_has(level, saved.user)} on {host} is saved already; to"
            " revoke it and save a new one, run the command again with --replace"
        )


def described(host: str, level: LoginLevel, token: SavedToken) -> str:
    """*token* as the line about it names it, up to its last day."""
    who = who_has(level, token.user)
    return f"a token for {who} on {host}, valid until {token.expires.date()}"


class Place(NamedTuple):
    """Where a command saves a token."""

    file: OpenTokenFile
    host: str
    certificate: str | None
    """The accepted certificate of the host, which is saved too."""


def save_token(
    place: Place,
    level: LoginLevel,
    token: SavedToken,
    old: SavedToken | None,
    progress: Progress,
) -> None:
    """Save *token* at *level*; *old*, which it replaces, is then left to revoke.

    Raises `CommandEndedError` when that failed: with `NOT_DONE` if the file has *token*
    all the same.
    """
    file, host, certificate = place
    kept = with_token(file.tokens.kept_for(host), level, token)
    kept = kept.model_copy(update={"certificate": certificate})
    result = f"saved {described(host, level, token)}"
    before = file.tokens
    failure = None
    try:
        try:
            file.save(before.with_vco(host, kept))
        except TokenFileError as error:
            failure = error
        # A save can fail although the new file is in place. Equal content would not
        # tell: the token can have been in the file before.
        in_place = file.tokens is not before
        if in_place:
            progress.done(result, old)
    except KeyboardInterrupt:
        # A second Ctrl-C stops the save anywhere; the first one only asks to stop.
        file.read_again()
        if file.tokens.kept_for(host) == kept:
            progress.done(result, old)
        raise
    if failure is not None:
        raise CommandEndedError(NOT_DONE if in_place else 1, str(failure))


async def end_old(
    sender: Sender, level: LoginLevel, old: SavedToken, progress: Progress
) -> None:
    """Revoke the token that was replaced, and keep in *progress* how that went."""
    revocation = await revoked(sender, level, old.token_id)
    progress.not_revoked = revocation.failure
    if revocation.failure is None:
        progress.replaced = None
        progress.ended = None if revocation.was_dead else old
