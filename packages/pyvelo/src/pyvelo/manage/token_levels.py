"""What differs between the tokens of an operator, an MSP and an enterprise."""

from datetime import timedelta

from pyvelo.client.endpoints import Call
from pyvelo.client.groups.enterprise import EnterpriseGroup
from pyvelo.client.groups.enterprise_proxy import EnterpriseProxyGroup
from pyvelo.client.groups.network import NetworkGroup
from pyvelo.client.schemas.api_token import (
    ApiTokenId,
    ApiTokenValue,
    CreateApiToken,
    CreateUserApiToken,
    EnterpriseOwner,
    MspOwner,
    OperatorOwner,
    TokenOwner,
)
from pyvelo.core import RowsModifiedConfirmation
from pyvelo.manage.token_common import VCO_FAILURES
from pyvelo.manage.token_file import OwnedToken, SavedToken, VcoTokens
from pyvelo.manage.token_login import (
    EnterpriseLogin,
    LoginLevel,
    LoginSession,
    MspLogin,
    OperatorLogin,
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


def download_call(level: LoginLevel) -> Call[..., ApiTokenId, ApiTokenValue]:
    """The call that fetches the value of a new token of *level*."""
    match level:
        case OperatorLogin():
            return NetworkGroup.download_network_api_token
        case MspLogin():
            return EnterpriseProxyGroup.download_enterprise_proxy_api_token
        case EnterpriseLogin():
            return EnterpriseGroup.download_enterprise_api_token


def _revoke_call(
    level: LoginLevel,
) -> Call[..., ApiTokenId, RowsModifiedConfirmation]:
    match level:
        case OperatorLogin():
            return NetworkGroup.revoke_network_api_token
        case MspLogin():
            return EnterpriseProxyGroup.revoke_enterprise_proxy_api_token
        case EnterpriseLogin():
            return EnterpriseGroup.revoke_enterprise_api_token


async def created_token(
    session: LoginSession, level: LoginLevel, name: str, days: int
) -> int:
    """Make a token for the user of *session*; its ID. Raises what `send` raises."""
    lifetime = timedelta(days=days) // timedelta(milliseconds=1)
    if isinstance(level, OperatorLogin):
        for_operator = CreateApiToken(name=name, lifetime_ms=lifetime)
        call = NetworkGroup.create_network_api_token
        return (await session.send(call, for_operator)).id_
    for_user = CreateUserApiToken(
        name=name, lifetime_ms=lifetime, enterprise_user_id=level.user_id
    )
    owned = (
        EnterpriseProxyGroup.create_enterprise_proxy_api_token
        if isinstance(level, MspLogin)
        else EnterpriseGroup.create_enterprise_api_token
    )
    return (await session.send(owned, for_user)).id_


async def revoke_token(session: LoginSession, level: LoginLevel, token_id: int) -> bool:
    """Revoke a token; whether the VCO confirmed it."""
    try:
        answer = await session.send(_revoke_call(level), ApiTokenId(id_=token_id))
    except VCO_FAILURES:
        return False
    return not answer.error and answer.rows == 1
