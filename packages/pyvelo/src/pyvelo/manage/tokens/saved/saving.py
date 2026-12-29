"""How the commands that save a token save it, end the old one, and tell how it went."""

from collections.abc import Callable
from typing import Final, NamedTuple

from pydantic import SecretStr

from pyvelo.manage.exit_codes import NOT_DONE
from pyvelo.manage.tokens.endings import Progress
from pyvelo.manage.tokens.messages import CommandEndedError, note, refusal
from pyvelo.manage.tokens.saved.file import (
    OpenTokenFile,
    SavedToken,
    TokenFileError,
    VcoTokens,
)
from pyvelo.manage.tokens.vco.calls import CertificateCheck
from pyvelo.manage.tokens.vco.levels import (
    Level,
    revoked_by_itself,
    saved_token,
    who_has,
    with_token,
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
            f"a token for {who_has(level, saved.user)} on {host} is saved already; to"
            " revoke it and save a new one, run the command again with --replace"
        )


def described(
    host: str, level: Level, token: SavedToken, *, by_id: bool = False
) -> str:
    """*token* as the line about it names it, up to its last day."""
    who = who_has(level, token.user, by_id=by_id)
    return f"token for {who} on {host}, valid until {token.expires.date()}"


class Place(NamedTuple):
    """Where a command saves a token."""

    file: OpenTokenFile
    host: str
    certificate: str | None
    """The accepted certificate of the host, which is saved too."""


def save_token(
    place: Place,
    level: Level,
    token: SavedToken,
    progress: Progress,
    *,
    result: str,
) -> None:
    """Save *token* at *level*; the old one is then left to revoke.

    *result* is told once the file has *token*. Raises `CommandEndedError` when somebody
    changed the token at *level* since *place* was opened, and when the save failed:
    with `NOT_DONE` if the file has *token* all the same.
    """
    file, host, certificate = place
    seen = _value_at(place, level)
    try:
        # An editor heeds no lock, and the answers of the VCO can take a while.
        file.read_again()
    except TokenFileError as error:
        raise CommandEndedError(1, str(error)) from error
    if _value_at(place, level) != seen:
        raise CommandEndedError(1, CHANGED_MEANWHILE)
    kept = with_token(file.tokens.kept_for(host), level, token)
    save_kept(
        file,
        host,
        kept.model_copy(update={"certificate": certificate}),
        done=lambda: progress.done(result),
        unknown=lambda: progress.may_be_saved(file.path, token),
    )


def _value_at(place: Place, level: Level) -> SecretStr | None:
    saved = saved_token(place.file.tokens.kept_for(place.host), level)
    return None if saved is None else saved.token


def save_kept(
    file: OpenTokenFile,
    host: str,
    kept: VcoTokens,
    *,
    done: Callable[[], None],
    unknown: Callable[[], None],
) -> None:
    """Save *kept* for *host*; calls *done* once the file has it.

    Calls *unknown* when Ctrl-C leaves that open. Raises `CommandEndedError` when the
    save failed: with `NOT_DONE` if the file has *kept* all the same.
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
        raise CommandEndedError(NOT_DONE if in_place else 1, str(failure))


async def end_old(
    host: str,
    level: Level,
    old: SavedToken,
    progress: Progress,
    *,
    verify: CertificateCheck,
) -> None:
    """Let the token that was replaced revoke itself; *progress* keeps how that went."""
    revocation = await revoked_by_itself(host, level, old, verify=verify)
    progress.not_revoked = revocation.failure
    if revocation.failure is None:
        progress.replaced = None
        progress.ended = old
        progress.ended_before = revocation.was_dead
