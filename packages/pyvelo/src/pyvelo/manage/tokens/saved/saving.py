"""How the commands that save a token save it, and tell how that went."""

from collections.abc import Callable
from typing import Final, NamedTuple

from pyvelo.manage.exit_codes import FAILED, NOT_DONE
from pyvelo.manage.tokens.endings import Progress
from pyvelo.manage.tokens.messages import CommandEndedError, note, refusal
from pyvelo.manage.tokens.saved.file import (
    OpenTokenFile,
    SavedToken,
    TokenFileError,
    VcoTokens,
)
from pyvelo.manage.tokens.vco.levels import (
    Entry,
    Level,
    saved_token,
    token_of,
    with_entry,
)

CHANGED_MEANWHILE: Final = "the saved tokens changed meanwhile: run the command again"


def tell_waiting() -> None:
    """Say that the lock of the tokens file is waited for."""
    note("another token command is changing the tokens file; waiting for it\n")


def refuse_second(host: str, level: Level, kept: VcoTokens, *, replace: bool) -> None:
    """Refuse a token beside the one *kept* at *level*, unless it is to *replace* it."""
    saved = saved_token(kept, level)
    if saved is not None and not replace:
        raise refusal(
            f"a {token_of(level, saved.user, host)} is saved already; to"
            " revoke it and save a new one, run the command again with --replace"
        )


def described(
    host: str, level: Level, token: SavedToken, *, by_id: bool = False
) -> str:
    """*token* as the line about it names it, up to its last day."""
    named = token_of(level, token.user, host, by_id=by_id)
    return f"{named}, valid until {token.expires.date()}"


class Place(NamedTuple):
    """Where a command saves a token."""

    file: OpenTokenFile
    host: str
    certificate: str | None
    """The accepted certificate of the host, which is saved too."""


def still_saved(kept: VcoTokens, level: Level, seen: SavedToken | None) -> bool:
    """Whether *kept* has the value of *seen* at *level*, or none if that is None."""
    now = saved_token(kept, level)
    return (now and now.token) == (seen and seen.token)


def save_token(place: Place, entry: Entry, progress: Progress, *, result: str) -> None:
    """Save *entry* and tell *result*; the old token is then left to revoke.

    Raises `CommandEndedError` when the save failed, or somebody changed the token.
    """
    file, host, certificate = place
    seen = saved_token(file.tokens.kept_for(host), entry.level)
    try:
        # An editor heeds no lock, and the answers of the VCO can take a while.
        file.read_again()
    except TokenFileError as error:
        raise CommandEndedError(FAILED, str(error)) from error
    kept = file.tokens.kept_for(host)
    if not still_saved(kept, entry.level, seen):
        raise CommandEndedError(FAILED, CHANGED_MEANWHILE)
    save_kept(
        file,
        host,
        with_entry(kept, entry).model_copy(update={"certificate": certificate}),
        done=lambda: progress.done(result),
        unknown=lambda: progress.may_be_saved(file.path, entry.token),
    )


def save_kept(
    file: OpenTokenFile,
    host: str,
    kept: VcoTokens,
    *,
    done: Callable[[], None],
    unknown: Callable[[], None],
) -> None:
    """Save *kept* for *host*; calls *done* once the file has it, *unknown* if unsure.

    Raises `CommandEndedError` if that failed: `NOT_DONE` if the file has it anyway.
    """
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
            done()
    except KeyboardInterrupt:
        # A second Ctrl-C stops the save anywhere; the first one only asks to stop.
        try:
            file.read_again()
        except (TokenFileError, KeyboardInterrupt):
            unknown()
        else:
            if file.tokens.kept_for(host) == kept:
                done()
        raise
    if failure is not None:
        raise CommandEndedError(NOT_DONE if in_place else FAILED, str(failure))
