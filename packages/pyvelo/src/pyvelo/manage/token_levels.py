"""What differs between the tokens of an operator, an MSP and an enterprise."""

from collections.abc import Awaitable, Callable
from typing import NamedTuple

import httpx2
from pydantic import BaseModel, SecretStr

from pyvelo.client import VcoClient
from pyvelo.client.endpoints import Call
from pyvelo.client.exceptions import VcoOperationError, is_revoke_of_ended_token
from pyvelo.client.groups.enterprise import EnterpriseGroup
from pyvelo.client.groups.enterprise_proxy import EnterpriseProxyGroup
from pyvelo.client.groups.network import NetworkGroup
from pyvelo.client.schemas.api_token import (
    ApiTokenId,
    ApiTokenValue,
    CreateApiToken,
    CreatedApiToken,
    CreateUserApiToken,
    EnterpriseOwner,
    MspOwner,
    OperatorOwner,
    TokenOwner,
)
from pyvelo.client.token_owner import ApiTokenDetails, token_details
from pyvelo.core import RowsModifiedConfirmation, VcoModel
from pyvelo.manage.token_common import VCO_FAILURES, checking, told
from pyvelo.manage.token_file import OwnedToken, SavedToken, VcoTokens
from pyvelo.manage.token_login import (
    EnterpriseLogin,
    LoginLevel,
    LoginSession,
    MspLogin,
    OperatorLogin,
    connection_error,
)


def who_has(level: LoginLevel, user: str) -> str:
    """The user of a token, with the MSP or enterprise, as a message names them."""
    match level:
        case OperatorLogin():
            return f"the operator {user}"
        case MspLogin():
            return f"the MSP {level.name} ({user})"
        case EnterpriseLogin():
            return f"the enterprise {level.name} ({user})"


def saved_token(kept: VcoTokens, level: LoginLevel) -> SavedToken | None:
    """The token kept at *level*, for the same MSP or enterprise."""
    match level:
        case OperatorLogin():
            return kept.operator
        case MspLogin():
            return kept.msps.get(level.owner_id)
        case EnterpriseLogin():
            return kept.enterprises.get(level.owner_id)


def with_token(kept: VcoTokens, level: LoginLevel, token: SavedToken) -> VcoTokens:
    """*kept* with *token* as the one of *level*."""
    match level, token:
        case MspLogin(), OwnedToken():
            return kept.with_owned("msps", level.owner_id, token)
        case EnterpriseLogin(), OwnedToken():
            return kept.with_owned("enterprises", level.owner_id, token)
        case _:
            return kept.with_operator(token)


def is_login_of(level: LoginLevel, owner: TokenOwner, username: str) -> bool:
    """Whether *owner* is the user *username* whose login *level* describes."""
    match level, owner:
        case OperatorLogin(), OperatorOwner():
            return owner.username.casefold() == username.casefold()
        case MspLogin(), MspOwner():
            theirs = (owner.enterprise_proxy_id, owner.user_id)
        case EnterpriseLogin(), EnterpriseOwner():
            theirs = (owner.enterprise_id, owner.user_id)
        case _:
            return False
    return theirs == (level.owner_id, level.user_id)


class LevelCalls(NamedTuple):
    """The token calls of one level, sent with the login's session."""

    create: Callable[[LoginSession, CreateApiToken], Awaitable[CreatedApiToken]]
    """Makes a token for the user who logged in."""
    download: Callable[[LoginSession, ApiTokenId], Awaitable[ApiTokenValue]]
    revoke: Callable[[LoginSession, ApiTokenId], Awaitable[RowsModifiedConfirmation]]


def level_calls(level: LoginLevel) -> LevelCalls:
    """The token calls of *level*."""
    match level:
        case OperatorLogin():
            return LevelCalls(
                _sent(NetworkGroup.create_network_api_token),
                _sent(NetworkGroup.download_network_api_token),
                _sent(NetworkGroup.revoke_network_api_token),
            )
        case MspLogin():
            return LevelCalls(
                _sent_for(
                    level.user_id,
                    EnterpriseProxyGroup.create_enterprise_proxy_api_token,
                ),
                _sent(EnterpriseProxyGroup.download_enterprise_proxy_api_token),
                _sent(EnterpriseProxyGroup.revoke_enterprise_proxy_api_token),
            )
        case EnterpriseLogin():
            return LevelCalls(
                _sent_for(level.user_id, EnterpriseGroup.create_enterprise_api_token),
                _sent(EnterpriseGroup.download_enterprise_api_token),
                _sent(EnterpriseGroup.revoke_enterprise_api_token),
            )


def _sent[Req: VcoModel, Res: BaseModel](
    call: Call[..., Req, Res],
) -> Callable[[LoginSession, Req], Awaitable[Res]]:
    return lambda session, request: session.send(call, request)


def _sent_for(
    user_id: int, call: Call[..., CreateUserApiToken, CreatedApiToken]
) -> Callable[[LoginSession, CreateApiToken], Awaitable[CreatedApiToken]]:
    return lambda session, new: session.send(
        call,
        CreateUserApiToken(
            name=new.name, lifetime_ms=new.lifetime_ms, enterprise_user_id=user_id
        ),
    )


async def revoke_failure(
    session: LoginSession, level: LoginLevel, token_id: int
) -> str | None:
    """Revoke a token; why it may still work, or None when it does not."""
    try:
        answer = await level_calls(level).revoke(session, ApiTokenId(id_=token_id))
    except VCO_FAILURES as error:
        ended = isinstance(error, VcoOperationError) and is_revoke_of_ended_token(error)
        return None if ended else told(error)
    if answer.error or answer.rows != 1:
        return answer.error or "the VCO did not confirm it"
    return None


async def token_facts(
    host: str, token: SecretStr, certificate: str | None
) -> ApiTokenDetails:
    """What the VCO tells about *token*, asked with it. Raises `VCO_FAILURES`."""
    try:
        async with VcoClient(
            host,
            token.get_secret_value(),
            verify_ssl=checking(certificate),
            read_only=True,
        ) as client:
            return await token_details(client)
    except httpx2.RequestError as error:
        failure = connection_error(host, error)
    # Raised outside the handler: httpx2's error holds the request with the token.
    raise failure
