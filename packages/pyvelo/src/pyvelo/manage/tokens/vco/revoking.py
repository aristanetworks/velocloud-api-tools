"""Revoking an API token: one just made, or an old one that ends itself."""

from collections.abc import Awaitable, Callable, Coroutine
from typing import Final, NamedTuple

from pyvelo.client.exceptions import (
    NOT_CONFIRMED,
    VcoCredentialsError,
    VcoNothingChangedError,
    VcoOperationError,
    VcoTokenFormatError,
    VcoTokenOwnerError,
    VcoUnconfirmedError,
    is_dead_token,
    is_revoke_of_ended_token,
)
from pyvelo.client.schemas.api_token import ApiTokenId
from pyvelo.manage.printable import printable
from pyvelo.manage.tokens.endings import Progress
from pyvelo.manage.tokens.messages import VCO_FAILURES, told
from pyvelo.manage.tokens.saved.file import SavedToken
from pyvelo.manage.tokens.vco.calls import CertificateCheck, Sender, signed_in
from pyvelo.manage.tokens.vco.levels import Level, level_calls


class Revocation(NamedTuple):
    """How the revoke of a token went."""

    failure: str | None = None
    """Why the token may still work, or None when it does not."""
    refused: bool = False
    """Whether that is a refusal, so that nothing changed."""
    was_dead: bool = False
    """Whether it did not work before either."""
    sent: bool = True
    """Whether the VCO was told to revoke it."""


async def revoked(sender: Sender, level: Level, token_id: int) -> Revocation:
    """Revoke the token *token_id*, which must be one that *sender* made."""
    # That a token is dead would be about the one that signs the call.
    return await _revoked(sender, level, token_id, is_over=is_revoke_of_ended_token)


async def _revoked(
    sender: Sender,
    level: Level,
    token_id: int,
    *,
    is_over: Callable[[VcoOperationError], bool],
) -> Revocation:
    """Revoke the token *token_id*; *is_over* tells which refusals say it was dead."""
    try:
        await level_calls(level).revoke(sender, ApiTokenId(id_=token_id))
    except VcoNothingChangedError:
        return Revocation(NOT_CONFIRMED)
    except VcoUnconfirmedError as error:
        return Revocation(printable(error.error))
    except VCO_FAILURES as error:
        if isinstance(error, VcoOperationError) and is_over(error):
            return Revocation(was_dead=True)
        return Revocation(told(error), refused=isinstance(error, VcoOperationError))
    return Revocation()


async def revoked_own(sender: Sender, level: Level, token_id: int) -> Revocation:
    """Let the token of *sender* revoke itself; the VCO has told *sender* its ID."""
    # The VCO has accepted the token, so only its death since then is one.
    return await _revoked(sender, level, token_id, is_over=is_dead_token)


type Revoking = Coroutine[object, object, Revocation]
"""A revoke that is sent once this is awaited."""


async def revoked_by_itself(
    host: str,
    level: Level,
    token: SavedToken,
    *,
    verify: CertificateCheck,
    carry_out: Callable[[Revoking], Awaitable[Revocation]] | None = None,
) -> Revocation:
    """Ask the VCO which token a saved one of *level* is, and let it revoke itself.

    *carry_out* awaits the revoke, once the VCO has told the ID.
    """
    # The saved ID can be wrong, or another token's once the VCO is installed again.
    try:
        async with signed_in(
            host, token.token, verify=verify, read_only=False
        ) as sender:
            try:
                own = await sender.details()
            except VCO_FAILURES as error:
                return _unsent(error)
            revoking = revoked_own(sender, level, own.token_id)
            return await (revoking if carry_out is None else carry_out(revoking))
    except VcoCredentialsError as error:
        return _unsent(error)


def _unsent(error: Exception) -> Revocation:
    """How a revoke went that was not sent, because of the *error* before it."""
    if isinstance(error, VcoOperationError) and is_dead_token(error):
        return Revocation(was_dead=True, sent=False)
    return Revocation(told(error), refused=isinstance(error, _REFUSALS), sent=False)


_REFUSALS: Final = (
    VcoOperationError,
    VcoCredentialsError,
    VcoTokenFormatError,
    VcoTokenOwnerError,
)
"""What a question about a token raises when the VCO, or the client, refuses it."""


async def end_old(
    host: str,
    level: Level,
    old: SavedToken,
    progress: Progress,
    *,
    verify: CertificateCheck,
) -> None:
    """Let the token that was replaced revoke itself; *progress* keeps how that went."""
    keep_end_of_old(
        await revoked_by_itself(host, level, old, verify=verify), old, progress
    )


def keep_end_of_old(
    revocation: Revocation, old: SavedToken, progress: Progress
) -> None:
    """Keep in *progress* how the *revocation* of the *old* token went."""
    progress.not_revoked = revocation.failure
    if revocation.failure is None:
        progress.replaced = None
        progress.ended = old
        progress.ended_before = revocation.was_dead
