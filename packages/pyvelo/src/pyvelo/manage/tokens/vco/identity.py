"""Asking the VCO whose an API token is and how long it was made for."""

from datetime import timedelta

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
from pyvelo.manage.tokens.messages import refusal, told
from pyvelo.manage.tokens.saved.file import LONGEST_DAYS
from pyvelo.manage.tokens.vco.calls import TokenSession
from pyvelo.manage.tokens.vco.levels import Level, owner_level


async def asked_owner(
    sender: TokenSession, *, dead: str, malformed: str
) -> tuple[Level, ApiTokenDetails]:
    """Whose token it is that *sender* sends with, and what the VCO tells about it.

    Refuses a token that does not work any more with *dead*, and a text that is no token
    with *malformed*.
    """
    try:
        details = await sender.details()
        return await owner_level(sender, details.owner), details
    except VcoOperationError as error:
        raise refusal(dead if is_dead_token(error) else told(error)) from error
    except VcoTokenFormatError as error:
        raise refusal(malformed) from error
    except VcoTokenOwnerError as error:
        raise refusal(
            f"the VCO does not tell whose token this is: {told(error)}"
        ) from error


def refuse_unsendable(token: SecretStr, *, malformed: str) -> None:
    """Refuse with *malformed* a text that no request can carry as a token."""
    try:
        _ = clean_token(token.get_secret_value())
    except VcoCredentialsError as error:
        raise refusal(malformed) from error


def same_token(one: SecretStr, other: SecretStr) -> bool:
    """Whether both are one token, which gets another value when it is refreshed."""
    try:
        return token_uuid(one.get_secret_value()) == token_uuid(
            other.get_secret_value()
        )
    except VcoTokenFormatError:
        return False


def days_made_for(details: ApiTokenDetails) -> int:
    """The lifetime of a token in whole days, as the file can keep it."""
    days = round((details.expires - details.created) / timedelta(days=1))
    return min(max(days, 1), LONGEST_DAYS)
