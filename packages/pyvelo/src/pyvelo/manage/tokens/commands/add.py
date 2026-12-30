"""`token add`: save an API token that was made in the VCO's web interface."""

import asyncio
from dataclasses import dataclass
from typing import Final

from pydantic import SecretStr

from pyvelo.manage.tokens.asked_secrets import API_TOKEN, asked_secret
from pyvelo.manage.tokens.certificate import checking
from pyvelo.manage.tokens.endings import (
    AWAITED_REVOKE,
    Progress,
    carried_out,
    telling_when_stopped,
)
from pyvelo.manage.tokens.messages import refusal
from pyvelo.manage.tokens.opening import looked_up
from pyvelo.manage.tokens.saved.file import changing_tokens
from pyvelo.manage.tokens.saved.saving import (
    Place,
    described,
    refuse_second,
    save_token,
    tell_waiting,
)
from pyvelo.manage.tokens.vco.calls import seen_through, signed_in
from pyvelo.manage.tokens.vco.identity import (
    asked_owner,
    days_made_for,
    refuse_unsendable,
    same_token,
)
from pyvelo.manage.tokens.vco.levels import saved_token, token_entry
from pyvelo.manage.tokens.vco.revoking import end_old

_INCOMPLETE: Final = (
    "this is not a complete API token; copy it again from the VCO's web interface"
)
_DEAD: Final = (
    "the VCO does not accept this token: it has expired, was revoked, or was made on"
    " another VCO"
)


@dataclass(frozen=True, slots=True, kw_only=True)
class AddOrder:
    """What the command line of `add` asks for."""

    host: str
    token_stdin: bool
    replace: bool
    trust: str | None


def add_token(order: AddOrder) -> int:
    """Save a token as *order* asks, and tell how that ended; the exit status."""
    progress = Progress(nothing="nothing was saved", unsaved="the token is not saved")
    return carried_out(lambda: _ask_and_keep(order, progress), progress)


def _ask_and_keep(order: AddOrder, progress: Progress) -> None:
    host, path, certificate = looked_up(order.host).opened(trust=order.trust)
    token = asked_secret(API_TOKEN, piped=order.token_stdin)
    _refuse_incomplete(token)
    with changing_tokens(path, waiting=tell_waiting) as file:
        place = Place(file, host, certificate)
        asyncio.run(_add(token, place, progress, replace=order.replace))


def _refuse_incomplete(token: SecretStr) -> None:
    # The client would take a first word for the scheme, and send the text as it is.
    if len(token.get_secret_value().split()) > 1:
        raise refusal(_INCOMPLETE)
    refuse_unsendable(token, malformed=_INCOMPLETE)


async def _add(
    token: SecretStr, place: Place, progress: Progress, *, replace: bool
) -> None:
    host, verify = place.host, checking(place.certificate)
    async with signed_in(host, token, verify=verify, read_only=True) as sender:
        level, details = await asked_owner(sender, dead=_DEAD, malformed=_INCOMPLETE)
        kept = place.file.tokens.kept_for(host)
        old = saved_token(kept, level)
        # Revoking the token that is added would end the only one the user has.
        again = old is not None and same_token(old.token, token)
        if again:
            old = None
        else:
            refuse_second(host, level, kept, replace=replace)
        entry = token_entry(level, token, details, lifetime_days=days_made_for(details))
        progress.unsaved = (
            "this command did not change the file; the token still works"
            if again
            else "the token is not saved; it still works"
        )
        progress.old = old
        result = f"saved a {described(host, level, entry.token)}"
        save_token(place, entry, progress, result=result)
        if old is not None:
            await telling_when_stopped(
                seen_through(end_old(host, level, old, progress, verify=verify)),
                AWAITED_REVOKE,
            )
