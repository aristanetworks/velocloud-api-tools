"""What differs between the tokens of an operator, an MSP and an enterprise."""

from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import NamedTuple, final

import httpx2
from pydantic import BaseModel, SecretStr, ValidationError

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
from pyvelo.manage.token_common import VCO_FAILURES, checking, printable, told
from pyvelo.manage.token_file import OwnedToken, SavedToken, VcoTokens
from pyvelo.manage.token_login import (
    EnterpriseLogin,
    LoginLevel,
    MspLogin,
    OperatorLogin,
    Sender,
    UnreadableAnswerError,
    connection_error,
)


def who_has(level: LoginLevel, user: str) -> str:
    """The user of a token, with the MSP or enterprise, as a message names them."""
    match level:
        case OperatorLogin():
            return f"the operator {printable(user)}"
        case MspLogin():
            return f"the MSP {printable(level.name)} ({printable(user)})"
        case EnterpriseLogin():
            return f"the enterprise {printable(level.name)} ({printable(user)})"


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
    """The token calls of one level, sent with a login's session or a token."""

    create: Callable[[Sender, CreateApiToken], Awaitable[CreatedApiToken]]
    """Makes a token for the user of the level."""
    download: Callable[[Sender, ApiTokenId], Awaitable[ApiTokenValue]]
    revoke: Callable[[Sender, ApiTokenId], Awaitable[RowsModifiedConfirmation]]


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
) -> Callable[[Sender, Req], Awaitable[Res]]:
    return lambda sender, request: sender.send(call, request)


def _sent_for(
    user_id: int, call: Call[..., CreateUserApiToken, CreatedApiToken]
) -> Callable[[Sender, CreateApiToken], Awaitable[CreatedApiToken]]:
    return lambda sender, new: sender.send(
        call,
        CreateUserApiToken(
            name=new.name, lifetime_ms=new.lifetime_ms, enterprise_user_id=user_id
        ),
    )


class Revocation(NamedTuple):
    """How the revoke of a token went."""

    failure: str | None = None
    """Why the token may still work, or None when it does not."""
    was_dead: bool = False
    """Whether it did not work before either."""


async def revoked(sender: Sender, level: LoginLevel, token_id: int) -> Revocation:
    """Revoke a token."""
    try:
        answer = await level_calls(level).revoke(sender, ApiTokenId(id_=token_id))
    except VCO_FAILURES as error:
        if isinstance(error, VcoOperationError) and is_revoke_of_ended_token(error):
            return Revocation(was_dead=True)
        return Revocation(told(error))
    if answer.error or answer.rows != 1:
        return Revocation(answer.error or "the VCO did not confirm it")
    return Revocation()


@final
class TokenSession:
    """Sends calls with an API token; `signed_in` makes it."""

    def __init__(self, host: str, client: VcoClient) -> None:
        """Send to *host* with *client*."""
        self._host = host
        self._client = client

    async def send[Req: VcoModel, Res: BaseModel](
        self, call: Call[..., Req, Res], request: Req
    ) -> Res:
        """The result of *call*; its errors are those of `LoginSession.send`."""
        try:
            return await self._reached(call.unscoped(self._client, request))
        except ValidationError:
            pass
        # Raised outside the handler: the validation error holds the whole answer.
        raise UnreadableAnswerError(call.method)

    async def details(self) -> ApiTokenDetails:
        """What the VCO tells about the token itself. Raises `VCO_FAILURES`."""
        return await self._reached(token_details(self._client))

    async def _reached[T](self, answer: Awaitable[T]) -> T:
        try:
            return await answer
        except httpx2.RequestError as error:
            failure = connection_error(self._host, error)
        # Raised outside the handler: httpx2's error holds the request with the token.
        raise failure


@asynccontextmanager
async def signed_in(
    host: str, token: SecretStr, certificate: str | None, *, read_only: bool
) -> AsyncGenerator[TokenSession]:
    """Send calls to *host* with *token*.

    Raises `VcoCredentialsError` when it has a character that cannot be sent.
    """
    async with VcoClient(
        host,
        token.get_secret_value(),
        verify_ssl=checking(certificate),
        read_only=read_only,
    ) as client:
        yield TokenSession(host, client)


def token_entry(
    level: LoginLevel, token: SecretStr, details: ApiTokenDetails, *, lifetime_days: int
) -> SavedToken:
    """*token* of a user of *level*, as the file keeps it."""
    saved = SavedToken(
        token=token,
        token_id=details.token_id,
        user=details.owner.username,
        user_id=details.owner.user_id,
        expires=details.expires,
        lifetime_days=lifetime_days,
    )
    if isinstance(level, OperatorLogin):
        return saved
    return OwnedToken.model_validate({**dict(saved), "name": level.name})
