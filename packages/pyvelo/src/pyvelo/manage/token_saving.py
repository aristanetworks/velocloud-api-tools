"""How the commands that save a token save it, end the old one, and tell how it went."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import NamedTuple

from pyvelo.manage.exit_codes import INTERRUPTED, NOT_DONE
from pyvelo.manage.token_common import (
    VCO_FAILURES,
    CommandEndedError,
    conclude,
    note,
    refusal,
    told,
)
from pyvelo.manage.token_file import (
    OpenTokenFile,
    SavedToken,
    TokenFileError,
    VcoTokens,
)
from pyvelo.manage.token_levels import revoke_failure, saved_token, who_has, with_token
from pyvelo.manage.token_login import LoginLevel, LoginRefused, Sender


@dataclass
class Progress:
    """What a command did so far; it is told however the command ends."""

    nothing: str
    """What is told when the command is stopped and there is nothing else to tell."""
    result: str | None = None
    replaced: SavedToken | None = None
    """An old token that is out of the file and may still work."""
    not_revoked: str | None = None
    """Why the revoke of the token that is left failed, if it was tried."""

    def lines(self) -> list[str]:
        """What there is to tell, one sentence a line."""
        lines = [] if self.result is None else [self.result]
        if self.replaced is not None:
            old = self.replaced
            lines.append(
                f"the old token (ID {old.token_id}, made for {old.user}, valid until"
                f" {old.expires.date()}) may still work: {self.by_hand()}"
            )
        return lines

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
    tell = note if only_notes or status == 1 else conclude
    tell("".join(f"{line}\n" for line in lines))
    return status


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
    before = file.tokens
    failure = None
    try:
        file.save(before.with_vco(host, kept))
    except TokenFileError as error:
        failure = error
    # A save can fail although the new file is in place. Equal content would not tell:
    # the token can have been in the file before.
    in_place = file.tokens is not before
    if in_place:
        progress.replaced = old
        progress.result = f"saved {described(host, level, token)}"
    if failure is not None:
        raise CommandEndedError(NOT_DONE if in_place else 1, str(failure))


async def end_old(
    sender: Sender, level: LoginLevel, old: SavedToken, progress: Progress
) -> None:
    """Revoke the token that was replaced, and keep in *progress* how that went."""
    progress.not_revoked = await revoke_failure(sender, level, old.token_id)
    if progress.not_revoked is None:
        progress.replaced = None
