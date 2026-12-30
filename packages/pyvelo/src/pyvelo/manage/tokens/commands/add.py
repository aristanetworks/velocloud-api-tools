"""`token add`: save an API token that was made in the VCO's web interface."""

import asyncio
from dataclasses import dataclass
from datetime import timedelta
from typing import Final

from pydantic import SecretStr

from pyvelo.client.auth import clean_token
from pyvelo.client.exceptions import (
    VcoCredentialsError,
    VcoOperationError,
    VcoTokenFormatError,
    VcoTokenOwnerError,
    is_dead_token,
)
from pyvelo.client.token_owner import ApiTokenDetails, token_uuid
from pyvelo.manage.tokens.asked_secrets import API_TOKEN, asked_secret
from pyvelo.manage.tokens.certificate import checking
from pyvelo.manage.tokens.endings import Progress, carried_out, telling_when_stopped
from pyvelo.manage.tokens.messages import refusal, told
from pyvelo.manage.tokens.opening import opened
from pyvelo.manage.tokens.saved.file import LONGEST_DAYS, changing_tokens
from pyvelo.manage.tokens.saved.saving import (
    Place,
    end_old,
    refuse_second,
    save_token,
    tell_waiting,
)
from pyvelo.manage.tokens.vco.calls import TokenSession, seen_through, signed_in
from pyvelo.manage.tokens.vco.levels import Level, owner_level, saved_token, token_entry

_INCOMPLETE: Final = (
    "this is not a complete API token; copy it again from the VCO's web interface"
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
    host, path, certificate = opened(order.host, trust=order.trust)
    token = asked_secret(API_TOKEN, piped=order.token_stdin)
    _refuse_unsendable(token)
    with changing_tokens(path, waiting=tell_waiting) as file:
        place = Place(file, host, certificate)
        asyncio.run(_add(token, place, progress, replace=order.replace))


def _refuse_unsendable(token: SecretStr) -> None:
    text = token.get_secret_value()
    # The client would take a first word for the scheme, and send the text as it is.
    if len(text.split()) > 1:
        raise refusal(_INCOMPLETE)
    try:
        _ = clean_token(text)
    except VcoCredentialsError as error:
        raise refusal(_INCOMPLETE) from error


async def _add(
    token: SecretStr, place: Place, progress: Progress, *, replace: bool
) -> None:
    host, verify = place.host, checking(place.certificate)
    async with signed_in(host, token, verify=verify, read_only=True) as sender:
        level, details = await _asked(sender)
        kept = place.file.tokens.kept_for(host)
        old = saved_token(kept, level)
        # Revoking the token that is added would end the only one the user has.
        again = old is not None and _same_token(old.token, token)
        if again:
            old = None
        else:
            refuse_second(host, level, kept, replace=replace)
        entry = token_entry(level, token, details, lifetime_days=_days(details))
        progress.unsaved = (
            "the file keeps this token as it was saved before"
            if again
            else "the token is not saved; it still works"
        )
        save_token(place, level, entry, old, progress)
        if old is not None:
            await telling_when_stopped(
                seen_through(end_old(host, level, old, progress, verify=verify)),
                "waiting for the answer to the revoke, which can take 5 seconds",
            )


async def _asked(sender: TokenSession) -> tuple[Level, ApiTokenDetails]:
    """Whose token it is that *sender* sends with, and what the VCO tells about it."""
    try:
        details = await sender.details()
        return await owner_level(sender, details.owner), details
    except VcoOperationError as error:
        raise refusal(
            "the VCO does not accept this token: it has expired, was revoked, or was"
            " made on another VCO"
            if is_dead_token(error)
            else told(error)
        ) from error
    except VcoTokenFormatError as error:
        raise refusal(_INCOMPLETE) from error
    except VcoTokenOwnerError as error:
        raise refusal(
            f"the VCO does not tell whose token this is: {told(error)}"
        ) from error


def _same_token(saved: SecretStr, added: SecretStr) -> bool:
    """Whether both are one token, which gets another value when it is renewed."""
    try:
        return token_uuid(saved.get_secret_value()) == token_uuid(
            added.get_secret_value()
        )
    except VcoTokenFormatError:
        return False


def _days(details: ApiTokenDetails) -> int:
    days = round((details.expires - details.created) / timedelta(days=1))
    return min(max(days, 1), LONGEST_DAYS)
