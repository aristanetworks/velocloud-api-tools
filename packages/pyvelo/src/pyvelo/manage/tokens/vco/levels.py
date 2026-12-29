"""What differs between the tokens of an operator, an MSP and an enterprise."""

from collections.abc import Awaitable, Callable, Coroutine
from dataclasses import dataclass
from typing import Final, NamedTuple

from pydantic import BaseModel, SecretStr

from pyvelo.client.endpoints import Call
from pyvelo.client.exceptions import (
    VcoCredentialsError,
    VcoOperationError,
    VcoTokenFormatError,
    VcoTokenOwnerError,
    is_dead_token,
    is_revoke_of_ended_token,
)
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
    GetUserByName,
    MspOwner,
    OperatorOwner,
    TokenOwner,
)
from pyvelo.client.schemas.enterprise import EnterpriseResult, GetEnterprise
from pyvelo.client.schemas.enterprise_proxy import (
    EnterpriseProxyResult,
    GetEnterpriseProxy,
)
from pyvelo.client.token_owner import (
    ENTERPRISE_USER_BY_NAME,
    MSP_USER_BY_NAME,
    ApiTokenDetails,
)
from pyvelo.core import RowsModifiedConfirmation, VcoModel
from pyvelo.manage.tokens.messages import VCO_FAILURES, printable, told
from pyvelo.manage.tokens.saved.file import OwnedToken, SavedToken, VcoTokens
from pyvelo.manage.tokens.vco.calls import (
    CertificateCheck,
    Sender,
    UnreadableAnswerError,
    signed_in,
)
from pyvelo.manage.tokens.vco.login import LoginRefused


@dataclass(frozen=True, slots=True)
class OperatorLevel:
    """An operator's token or login."""


@dataclass(frozen=True, slots=True, kw_only=True)
class OwnedLevel:
    """The token or login of a user of an MSP or enterprise."""

    owner_id: int
    name: str
    """The name of the MSP or enterprise."""
    user_id: int


@dataclass(frozen=True, slots=True, kw_only=True)
class MspLevel(OwnedLevel):
    """The token or login of a user of the MSP *owner_id*."""


@dataclass(frozen=True, slots=True, kw_only=True)
class EnterpriseLevel(OwnedLevel):
    """The token or login of a user of the enterprise *owner_id*."""


type Level = OperatorLevel | MspLevel | EnterpriseLevel


async def login_level(session: Sender, username: str, *, operator: bool) -> Level:
    """Whose login *session* is, as the VCO tells it; an *operator*'s needs no question.

    Raises `LoginRefused` when it is neither an MSP's nor an enterprise's, and what
    `Sender.send` raises.
    """
    if operator:
        return OperatorLevel()
    by_name = GetUserByName(username=username)
    msp = await _unless_refused(_own_msp(session))
    if not isinstance(msp, VcoOperationError):
        user = await session.send(MSP_USER_BY_NAME, by_name)
        return _msp_level(msp, user.id_)
    enterprise = await _unless_refused(_own_enterprise(session))
    if not isinstance(enterprise, VcoOperationError):
        user = await session.send(ENTERPRISE_USER_BY_NAME, by_name)
        return _enterprise_level(enterprise, user.id_)
    raise LoginRefused(
        f"the VCO names no MSP and no enterprise for this login: {told(msp)};"
        f" {told(enterprise)}"
    )


async def owner_level(sender: Sender, owner: TokenOwner) -> Level:
    """The level of *owner*, whose token *sender* sends with, as the VCO names it.

    Raises what `Sender.send` raises.
    """
    match owner:
        case OperatorOwner():
            return OperatorLevel()
        case MspOwner():
            return _msp_level(await _own_msp(sender), owner.user_id)
        case EnterpriseOwner():
            return _enterprise_level(await _own_enterprise(sender), owner.user_id)


def _own_msp(sender: Sender) -> Awaitable[EnterpriseProxyResult]:
    return sender.send(EnterpriseProxyGroup.get_enterprise_proxy, GetEnterpriseProxy())


def _own_enterprise(sender: Sender) -> Awaitable[EnterpriseResult]:
    return sender.send(EnterpriseGroup.get_enterprise, GetEnterprise())


def _msp_level(msp: EnterpriseProxyResult, user_id: int) -> MspLevel:
    if not isinstance(msp.name, str):
        raise UnreadableAnswerError(EnterpriseProxyGroup.get_enterprise_proxy.method)
    return MspLevel(owner_id=msp.id_, name=msp.name, user_id=user_id)


def _enterprise_level(enterprise: EnterpriseResult, user_id: int) -> EnterpriseLevel:
    return EnterpriseLevel(
        owner_id=enterprise.id_, name=enterprise.name, user_id=user_id
    )


async def _unless_refused[Res](answer: Awaitable[Res]) -> Res | VcoOperationError:
    """The *answer*, or the VCO's refusal of the call to a user of another level."""
    try:
        return await answer
    except VcoOperationError as error:
        # Such an error is about the session itself, which has ended.
        if error.error.startswith("tokenError"):
            raise
        return error


def owner_shown(level: OwnedLevel, *, by_id: bool) -> str:
    """The MSP or enterprise of *level* as a message names it; *by_id* adds its ID."""
    kind = "MSP" if isinstance(level, MspLevel) else "enterprise"
    return f"{kind} {printable(level.name)}{f' (ID {level.owner_id})' if by_id else ''}"


def who_has(level: Level, user: str, *, by_id: bool = False) -> str:
    """The user of a token, with the MSP or enterprise, as a message names them."""
    if isinstance(level, OperatorLevel):
        return f"the operator {printable(user)}"
    return f"the {owner_shown(level, by_id=by_id)} ({printable(user)})"


def saved_token(kept: VcoTokens, level: Level) -> SavedToken | None:
    """The token kept at *level*, for the same MSP or enterprise."""
    match level:
        case OperatorLevel():
            return kept.operator
        case MspLevel():
            return kept.msps.get(level.owner_id)
        case EnterpriseLevel():
            return kept.enterprises.get(level.owner_id)


def with_token(kept: VcoTokens, level: Level, token: SavedToken | None) -> VcoTokens:
    """*kept* with *token* as the one of *level*, or with none.

    Raises `TypeError` for the token of an operator at another level, and the reverse.
    """
    match level, token:
        case MspLevel(), OwnedToken() | None:
            return kept.with_owned("msps", level.owner_id, token)
        case EnterpriseLevel(), OwnedToken() | None:
            return kept.with_owned("enterprises", level.owner_id, token)
        case OperatorLevel(), SavedToken() | None if not isinstance(token, OwnedToken):
            return kept.with_operator(token)
        case _:
            raise TypeError(f"{type(level).__name__} has no {type(token).__name__}")


def is_login_of(level: Level, owner: TokenOwner, username: str) -> bool:
    """Whether *owner* is the user *username* whose login *level* describes."""
    match level, owner:
        case OperatorLevel(), OperatorOwner():
            return owner.username.casefold() == username.casefold()
        case MspLevel(), MspOwner():
            theirs = (owner.enterprise_proxy_id, owner.user_id)
        case EnterpriseLevel(), EnterpriseOwner():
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


def level_calls(level: Level) -> LevelCalls:
    """The token calls of *level*."""
    match level:
        case OperatorLevel():
            return LevelCalls(
                _sent(NetworkGroup.create_network_api_token),
                _sent(NetworkGroup.download_network_api_token),
                _sent(NetworkGroup.revoke_network_api_token),
            )
        case MspLevel():
            return LevelCalls(
                _sent_for(
                    level.user_id,
                    EnterpriseProxyGroup.create_enterprise_proxy_api_token,
                ),
                _sent(EnterpriseProxyGroup.download_enterprise_proxy_api_token),
                _sent(EnterpriseProxyGroup.revoke_enterprise_proxy_api_token),
            )
        case EnterpriseLevel():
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
    refused: bool = False
    """Whether that is a refusal, so that nothing changed."""
    was_dead: bool = False
    """Whether it did not work before either."""
    sent: bool = True
    """Whether the VCO was told to revoke it."""


async def revoked(sender: Sender, level: Level, token_id: int) -> Revocation:
    """Revoke the token *token_id*, which must be one that *sender* made."""
    return await _revoked(
        sender,
        level,
        token_id,
        is_over=lambda error: is_dead_token(error) or is_revoke_of_ended_token(error),
    )


async def _revoked(
    sender: Sender,
    level: Level,
    token_id: int,
    *,
    is_over: Callable[[VcoOperationError], bool],
) -> Revocation:
    """Revoke the token *token_id*; *is_over* tells which refusals say it was dead."""
    try:
        answer = await level_calls(level).revoke(sender, ApiTokenId(id_=token_id))
    except VCO_FAILURES as error:
        if isinstance(error, VcoOperationError) and is_over(error):
            return Revocation(was_dead=True)
        return Revocation(told(error), refused=isinstance(error, VcoOperationError))
    if answer.error or answer.rows != 1:
        return Revocation(
            printable(answer.error) if answer.error else "the VCO did not confirm it"
        )
    return Revocation()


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

    Its saved ID is not used: it can be wrong, or that of another token after the VCO
    was installed again. *carry_out* awaits the revoke, once the VCO has told the ID.
    """
    try:
        async with signed_in(
            host, token.token, verify=verify, read_only=False
        ) as sender:
            try:
                own = await sender.details()
            except VCO_FAILURES as error:
                return _unsent(error)
            # The VCO has accepted the token, so only its death since then is one.
            revoking = _revoked(sender, level, own.token_id, is_over=is_dead_token)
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


def token_entry(
    level: Level, token: SecretStr, details: ApiTokenDetails, *, lifetime_days: int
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
    if isinstance(level, OperatorLevel):
        return saved
    return OwnedToken.model_validate({**dict(saved), "name": level.name})
