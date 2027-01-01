"""What differs between the tokens of an operator, an MSP and an enterprise."""

from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import ClassVar, Final, Literal, NamedTuple, final

from pydantic import BaseModel, SecretStr

from pyvelo.client.endpoints import Call, WriteCall
from pyvelo.client.enums import UserType
from pyvelo.client.exceptions import VcoOperationError, is_credential_refusal
from pyvelo.client.groups.enterprise import EnterpriseGroup
from pyvelo.client.groups.enterprise_proxy import EnterpriseProxyGroup
from pyvelo.client.groups.network import NetworkGroup
from pyvelo.client.owner_probes import (
    ENTERPRISE_PROBE,
    MSP_PROBE,
    OWNER_PROBES,
    OwnerType,
)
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
    TokenOwnerRecord,
)
from pyvelo.client.token_owner import (
    ENTERPRISE_USER_BY_NAME,
    MSP_USER_BY_NAME,
    ApiTokenDetails,
)
from pyvelo.core import VcoModel
from pyvelo.manage.printable import printable
from pyvelo.manage.tokens.messages import told
from pyvelo.manage.tokens.saved.file import (
    OwnedSection,
    OwnedToken,
    SavedToken,
    VcoTokens,
)
from pyvelo.manage.tokens.vco.calls import Sender, UnreadableAnswerError
from pyvelo.manage.tokens.vco.login import LoginRefused

type LevelWord = Literal["operator", "msp", "enterprise"]
"""A level as the command line names it."""
type _Sent[Req, Res] = Callable[[Sender, Req], Awaitable[Res]]


class LevelCalls(NamedTuple):
    """The token calls of one level, sent with a login's session or a token."""

    create: _Sent[CreateApiToken, CreatedApiToken]
    """Makes a token for the user of the level."""
    download: _Sent[ApiTokenId, ApiTokenValue]
    revoke: _Sent[ApiTokenId, None]


class Owner(NamedTuple):
    """An MSP or an enterprise."""

    id_: int
    name: str


@final
@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class OwnerKind:
    """What an MSP or an enterprise is to the tokens of its users."""

    word: LevelWord
    shown: str
    """What a message calls one."""
    section: OwnedSection
    """Where the tokens file has their tokens."""
    own: Callable[[Sender], Awaitable[Owner]]
    """Reads the sender's own one."""
    user_by_name: _Sent[GetUserByName, TokenOwnerRecord]
    id_in: Callable[[TokenOwner], int | None]
    """Its ID in the owner of a token, None for an owner of another kind."""
    calls: Callable[[int], LevelCalls]
    """The token calls for the user with an ID."""


def _sent[Req: VcoModel, Res: BaseModel](call: Call[..., Req, Res]) -> _Sent[Req, Res]:
    return lambda sender, request: sender.send(call, request)


def _sent_write[Req: VcoModel](call: WriteCall[..., Req]) -> _Sent[Req, None]:
    async def send(sender: Sender, request: Req) -> None:
        call.confirm(await sender.send(call.counted, request))

    return send


def _sent_for(
    user_id: int, call: Call[..., CreateUserApiToken, CreatedApiToken]
) -> _Sent[CreateApiToken, CreatedApiToken]:
    return lambda sender, new: sender.send(
        call,
        CreateUserApiToken(
            name=new.name, lifetime_ms=new.lifetime_ms, enterprise_user_id=user_id
        ),
    )


async def _own_msp(sender: Sender) -> Owner:
    msp = await sender.send(MSP_PROBE.call, MSP_PROBE.request)
    if not isinstance(msp.name, str):
        raise UnreadableAnswerError(MSP_PROBE.call.method)
    return Owner(msp.id_, msp.name)


async def _own_enterprise(sender: Sender) -> Owner:
    enterprise = await sender.send(ENTERPRISE_PROBE.call, ENTERPRISE_PROBE.request)
    return Owner(enterprise.id_, enterprise.name)


MSP: Final = OwnerKind(
    word="msp",
    shown="MSP",
    section="msps",
    own=_own_msp,
    user_by_name=_sent(MSP_USER_BY_NAME),
    id_in=lambda owner: (
        owner.enterprise_proxy_id if isinstance(owner, MspOwner) else None
    ),
    calls=lambda user_id: LevelCalls(
        _sent_for(user_id, EnterpriseProxyGroup.create_enterprise_proxy_api_token),
        _sent(EnterpriseProxyGroup.download_enterprise_proxy_api_token),
        _sent_write(EnterpriseProxyGroup.revoke_enterprise_proxy_api_token),
    ),
)
ENTERPRISE: Final = OwnerKind(
    word="enterprise",
    shown="enterprise",
    section="enterprises",
    own=_own_enterprise,
    user_by_name=_sent(ENTERPRISE_USER_BY_NAME),
    id_in=lambda owner: (
        owner.enterprise_id if isinstance(owner, EnterpriseOwner) else None
    ),
    calls=lambda user_id: LevelCalls(
        _sent_for(user_id, EnterpriseGroup.create_enterprise_api_token),
        _sent(EnterpriseGroup.download_enterprise_api_token),
        _sent_write(EnterpriseGroup.revoke_enterprise_api_token),
    ),
)
OWNER_KINDS: Final[Mapping[OwnerType, OwnerKind]] = {
    UserType.MSP: MSP,
    UserType.ENTERPRISE: ENTERPRISE,
}


@dataclass(frozen=True, slots=True)
class OperatorLevel:
    """An operator's token or login."""

    word: ClassVar[LevelWord] = "operator"
    shown: ClassVar[str] = "operator"


@dataclass(frozen=True, slots=True, kw_only=True)
class OwnedLevel:
    """The token or login of a user of an MSP or enterprise."""

    kind: OwnerKind
    owner_id: int
    name: str
    """The name of the MSP or enterprise."""
    user_id: int

    @property
    def word(self) -> LevelWord:
        """The level as the command line names it."""
        return self.kind.word


type Level = OperatorLevel | OwnedLevel
SHOWN: Final[Mapping[LevelWord, str]] = {
    OperatorLevel.word: OperatorLevel.shown,
    **{kind.word: kind.shown for kind in OWNER_KINDS.values()},
}
"""What a message calls the owner of a token at each level."""


class OperatorEntry(NamedTuple):
    """An operator's token, to be saved."""

    level: OperatorLevel
    token: SavedToken


class OwnedEntry(NamedTuple):
    """The token of an MSP's or an enterprise's user, to be saved."""

    level: OwnedLevel
    token: OwnedToken


type Entry = OperatorEntry | OwnedEntry


class OwnOwner(NamedTuple):
    """The MSP or enterprise that a sender belongs to."""

    kind: OwnerKind
    owner: Owner


class NoOwnerError(Exception):
    """The VCO names no MSP or enterprise of the kinds asked for."""

    def __init__(self, refusals: Iterable[str]) -> None:
        """The error with the VCO's reason for each kind."""
        self.refusals: tuple[str, ...] = tuple(refusals)
        super().__init__("; ".join(self.refusals))


async def own_owner(sender: Sender, kinds: Iterable[OwnerKind]) -> OwnOwner:
    """The sender's own MSP or enterprise, of the first of *kinds* that answers.

    Raises `NoOwnerError` when none does, and what `Sender.send` does; a refusal of
    the token or the login itself is not a reason to ask for the next kind.
    """
    refusals: list[str] = []
    for kind in kinds:
        try:
            return OwnOwner(kind, await kind.own(sender))
        except VcoOperationError as error:
            if is_credential_refusal(error):
                raise
            refusals.append(told(error))
    raise NoOwnerError(refusals)


async def login_level(session: Sender, username: str, *, operator: bool) -> Level:
    """Whose login *session* is, as the VCO tells it; an *operator*'s needs no question.

    Raises `LoginRefused` for one of no MSP or enterprise, and what `Sender.send` does.
    """
    if operator:
        return OperatorLevel()
    kinds = [OWNER_KINDS[probe.user_type] for probe in OWNER_PROBES]
    try:
        kind, owner = await own_owner(session, kinds)
    except NoOwnerError as error:
        raise LoginRefused(
            f"the VCO names no MSP and no enterprise for this login: {error}"
        ) from error
    user = await kind.user_by_name(session, GetUserByName(username=username))
    return _owned_level(kind, owner, user.id_)


async def owner_level(sender: Sender, owner: TokenOwner) -> Level:
    """The level of *owner*, whose token *sender* sends with, as the VCO names it.

    Raises what `Sender.send` raises.
    """
    if isinstance(owner, OperatorOwner):
        return OperatorLevel()
    kind = OWNER_KINDS[owner.user_type]
    return _owned_level(kind, await kind.own(sender), owner.user_id)


def _owned_level(kind: OwnerKind, owner: Owner, user_id: int) -> OwnedLevel:
    return OwnedLevel(kind=kind, owner_id=owner.id_, name=owner.name, user_id=user_id)


def owner_shown(level: OwnedLevel, *, by_id: bool) -> str:
    """The MSP or enterprise of *level* as a message names it; *by_id* adds its ID."""
    id_ = f" (ID {level.owner_id})" if by_id else ""
    return f"{level.kind.shown} {printable(level.name)}{id_}"


def who_has(level: Level, user: str, *, by_id: bool = False) -> str:
    """The user of a token, with the MSP or enterprise, as a message names them."""
    if isinstance(level, OperatorLevel):
        return f"the {level.shown} {printable(user)}"
    return f"the {owner_shown(level, by_id=by_id)} ({printable(user)})"


def token_of(level: Level, user: str, host: str, *, by_id: bool = False) -> str:
    """A token on *host* as a message names it, without an article."""
    return f"token for {who_has(level, user, by_id=by_id)} on {printable(host)}"


def saved_token(kept: VcoTokens, level: Level) -> SavedToken | None:
    """The token kept at *level*, for the same MSP or enterprise."""
    if isinstance(level, OperatorLevel):
        return kept.operator
    return kept.owned(level.kind.section).get(level.owner_id)


def with_entry(kept: VcoTokens, entry: Entry) -> VcoTokens:
    """*kept* with the token of *entry* as the one of its level."""
    match entry:
        case OperatorEntry(token=token):
            return kept.with_operator(token)
        case OwnedEntry(level, token):
            return kept.with_owned(level.kind.section, level.owner_id, token)


def without_token(kept: VcoTokens, level: Level) -> VcoTokens:
    """*kept* with no token at *level*."""
    if isinstance(level, OperatorLevel):
        return kept.with_operator(None)
    return kept.with_owned(level.kind.section, level.owner_id, None)


def is_login_of(level: Level, owner: TokenOwner, username: str) -> bool:
    """Whether *owner* is the user *username* whose login *level* describes."""
    if isinstance(level, OperatorLevel):
        return (
            isinstance(owner, OperatorOwner)
            and owner.username.casefold() == username.casefold()
        )
    theirs = (level.kind.id_in(owner), owner.user_id)
    return theirs == (level.owner_id, level.user_id)


def level_calls(level: Level) -> LevelCalls:
    """The token calls of *level*."""
    if isinstance(level, OwnedLevel):
        return level.kind.calls(level.user_id)
    return LevelCalls(
        _sent(NetworkGroup.create_network_api_token),
        _sent(NetworkGroup.download_network_api_token),
        _sent_write(NetworkGroup.revoke_network_api_token),
    )


def token_entry(
    level: Level, token: SecretStr, details: ApiTokenDetails, *, lifetime_days: int
) -> Entry:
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
        return OperatorEntry(level, saved)
    return OwnedEntry(level, saved.owned_by(level.name))
