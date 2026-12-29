"""`token revoke`: end a saved API token in the VCO and take it out of the file."""

import asyncio
from dataclasses import dataclass
from typing import Final

from pyvelo.manage.exit_codes import NOT_DONE
from pyvelo.manage.tokens.certificate import checking
from pyvelo.manage.tokens.endings import (
    AWAITED_REVOKE,
    Progress,
    carried_out,
    telling_when_stopped,
)
from pyvelo.manage.tokens.messages import CommandEndedError, refusal
from pyvelo.manage.tokens.opening import opened
from pyvelo.manage.tokens.saved.choice import ChosenToken, LevelWord, chosen_token
from pyvelo.manage.tokens.saved.file import TokenFileError, VcoTokens, changing_tokens
from pyvelo.manage.tokens.saved.saving import Place, save_kept, tell_waiting
from pyvelo.manage.tokens.vco.calls import seen_through
from pyvelo.manage.tokens.vco.levels import (
    revoked_by_itself,
    saved_token,
    who_has,
    with_token,
)

_MAY_BE_REVOKED: Final = "the token may be revoked: run the command again"


@dataclass(frozen=True, slots=True, kw_only=True)
class RevokeOrder:
    """What the command line of `revoke` asks for."""

    host: str
    level: LevelWord
    name: str | None
    trust: str | None


def revoke_token(order: RevokeOrder) -> int:
    """Revoke a saved token as *order* asks, and tell how it ended; the exit status."""
    progress = Progress(nothing="nothing was sent")
    return carried_out(lambda: _choose_and_end(order, progress), progress)


def _choose_and_end(order: RevokeOrder, progress: Progress) -> None:
    def choice(host: str, kept: VcoTokens) -> ChosenToken:
        return chosen_token(host, kept, order.level, order.name)

    host, path, certificate = opened(order.host, trust=order.trust, check=choice)
    with changing_tokens(path, waiting=tell_waiting) as file:
        chosen = choice(host, file.tokens.kept_for(host))
        ending = _end(Place(file, host, certificate), chosen, progress)
        # The lock is taken outside: waiting for it inside would hold off Ctrl-C.
        asyncio.run(telling_when_stopped(seen_through(ending), AWAITED_REVOKE))


async def _end(place: Place, chosen: ChosenToken, progress: Progress) -> None:
    """Revoke the *chosen* token and remove it; *progress* keeps how that ended.

    An error would be lost when Ctrl-C came before the answer.
    """
    level, token = chosen
    progress.result = _MAY_BE_REVOKED
    revocation = await revoked_by_itself(
        place.host, level, token, verify=checking(place.certificate)
    )
    failure = revocation.failure
    if failure is None:
        _remove(place, chosen, progress, was_dead=revocation.was_dead)
        return
    ended = (
        refusal(failure)
        if revocation.refused
        else CommandEndedError(1, f"{failure}\n{_MAY_BE_REVOKED}")
    )
    progress.status, progress.result = ended.status, str(ended)


def _remove(
    place: Place, chosen: ChosenToken, progress: Progress, *, was_dead: bool
) -> None:
    """Take the *chosen* token, which does not work any more, out of the file."""
    file, host, certificate = place
    level, token = chosen
    named = f"the token for {who_has(level, token.user)} on {host}"
    if was_dead:
        removed = f"{named} did not work any more; it is removed"
        ended = "the token does not work any more"
    else:
        removed, ended = f"revoked {named}", "the token is revoked"
    again = f"in {file.path}: run the command again"

    def done() -> None:
        progress.result = removed

    def unknown() -> None:
        progress.result = f"{ended}, but may still be {again}"

    progress.result = f"{ended}, but still {again}"
    try:
        # An editor heeds no lock, and the answer can take a while.
        file.read_again()
        kept = file.tokens.kept_for(host)
        there = saved_token(kept, level)
        if there is None or there.token != token.token:
            done()
            return
        kept = with_token(kept, level, None)
        if certificate is not None:
            kept = kept.model_copy(update={"certificate": certificate})
        save_kept(file, host, kept, done=done, unknown=unknown)
    except (TokenFileError, CommandEndedError) as error:
        progress.status = NOT_DONE
        progress.result = f"{error}\n{progress.result}"
