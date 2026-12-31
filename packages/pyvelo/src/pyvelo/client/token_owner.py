"""The user the client's API token was created for, and the token's own details."""

from __future__ import annotations

import base64
import json
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Final, NamedTuple, final
from weakref import WeakKeyDictionary

from anyio import Lock

from pyvelo.client.attributes import read
from pyvelo.client.endpoints import Call, Group, ListCall
from pyvelo.client.enterprise_client import EnterpriseClient
from pyvelo.client.exceptions import (
    VcoOperationError,
    VcoTokenFormatError,
    VcoTokenOwnerError,
    is_dead_token,
)
from pyvelo.client.schemas.api_token import (
    ApiTokenRow,
    EnterpriseOwner,
    GetUserById,
    GetUserByName,
    MspOwner,
    OperatorOwner,
    TokenOwner,
    TokenOwnerRecord,
)
from pyvelo.client.schemas.enterprise import GetEnterpriseApiTokens
from pyvelo.client.schemas.enterprise_proxy import GetEnterpriseProxyApiTokens
from pyvelo.client.schemas.network import GetNetworkApiTokens

if TYPE_CHECKING:
    from pyvelo.client.protocol import VcoClientProtocol

_JWT_SEGMENTS: Final = 3


@final
class _TokenOwnerCalls(Group):
    """The reads of the lookup, sent without the client's default enterprise."""

    network_tokens = ListCall(
        method="network/getApiTokens",
        request=GetNetworkApiTokens,
        attributes=read("access"),
        item=ApiTokenRow,
    )
    enterprise_tokens = ListCall(
        method="enterprise/getApiTokens",
        request=GetEnterpriseApiTokens,
        attributes=read("access"),
        item=ApiTokenRow,
    )
    operator_user = Call(
        method="operatorUser/getOperatorUser",
        request=GetUserById,
        attributes=read("access"),
        result=TokenOwnerRecord,
    )
    enterprise_proxy_user = Call(
        method="enterpriseProxy/getEnterpriseProxyUser",
        request=GetUserById,
        attributes=read("access"),
        result=TokenOwnerRecord,
    )
    enterprise_user = Call(
        method="enterpriseUser/getEnterpriseUser",
        request=GetUserById,
        attributes=read("access"),
        result=TokenOwnerRecord,
    )


def _by_name(
    by_id: Call[..., GetUserById, TokenOwnerRecord],
) -> Call[..., GetUserByName, TokenOwnerRecord]:
    return Call(
        method=by_id.method,
        request=GetUserByName,
        attributes=by_id.attributes,
        result=by_id.result,
    )


MSP_USER_BY_NAME: Final = _by_name(_TokenOwnerCalls.enterprise_proxy_user)
"""Reads the user of that name of the caller's own MSP."""
ENTERPRISE_USER_BY_NAME: Final = _by_name(_TokenOwnerCalls.enterprise_user)
"""Reads the user of that name of the caller's own enterprise."""


class ApiTokenDetails(NamedTuple):
    """What the VCO tells about the client's own API token."""

    owner: TokenOwner
    token_id: int
    created: datetime
    expires: datetime


type _UserRead = Callable[[_TokenOwnerCalls, int], Awaitable[TokenOwnerRecord]]


class _Match(NamedTuple):
    owner_id: int
    scope: dict[str, int]


class _Found(NamedTuple):
    owner: TokenOwner
    row: ApiTokenRow


class _Kind(NamedTuple):
    owner_type: Callable[..., TokenOwner]
    read_user: _UserRead
    match: Callable[[ApiTokenRow], _Match | None]


def _match(owner_id: int | None, **scope: int | None) -> _Match | None:
    present = {name: value for name, value in scope.items() if value is not None}
    if owner_id is None or len(present) < len(scope):
        return None
    return _Match(owner_id, present)


_KINDS: Final[tuple[_Kind, ...]] = (
    _Kind(
        OperatorOwner,
        lambda calls, user_id: calls.operator_user.send(GetUserById(id_=user_id)),
        lambda row: _match(row.created_for_operator_user_id),
    ),
    _Kind(
        MspOwner,
        lambda calls, user_id: calls.enterprise_proxy_user.send(
            GetUserById(id_=user_id)
        ),
        lambda row: _match(
            row.created_for_enterprise_user_id,
            enterprise_proxy_id=row.enterprise_proxy_id,
        ),
    ),
    _Kind(
        EnterpriseOwner,
        lambda calls, user_id: calls.enterprise_user.send(GetUserById(id_=user_id)),
        lambda row: _match(
            row.created_for_enterprise_user_id, enterprise_id=row.enterprise_id
        ),
    ),
)


def token_uuid(token: str) -> uuid.UUID:
    """What tells the JWT *token* from every other one: its ``tokenUuid`` claim.

    Raises ``VcoTokenFormatError`` when it has none.
    """
    segments = token.rsplit(maxsplit=1)[-1].split(".")
    claim: object = None
    if len(segments) == _JWT_SEGMENTS:
        payload = segments[1] + "=" * (-len(segments[1]) % 4)
        try:
            claims: object = json.loads(base64.urlsafe_b64decode(payload))
        except ValueError:
            claims = None
        if isinstance(claims, dict):
            claim = claims.get("tokenUuid")  # pyright: ignore[reportUnknownMemberType]  # json.loads gives an untyped dict
    try:
        if isinstance(claim, str):
            return uuid.UUID(claim)
    except ValueError:
        pass
    raise VcoTokenFormatError("The API token has no tokenUuid claim that is a UUID.")


async def _find_row(
    client: VcoClientProtocol, calls: _TokenOwnerCalls, token_uuid: uuid.UUID
) -> ApiTokenRow:
    refusals: list[str] = []
    for scope, read_rows in (
        ("network", lambda: calls.network_tokens.send(GetNetworkApiTokens())),
        (
            "enterpriseProxy",
            lambda: client.enterprise_proxy.get_enterprise_proxy_api_tokens.send(
                GetEnterpriseProxyApiTokens()
            ),
        ),
        ("enterprise", lambda: calls.enterprise_tokens.send(GetEnterpriseApiTokens())),
    ):
        try:
            rows = await read_rows()
        except VcoOperationError as error:
            if error.code is None or is_dead_token(error):
                raise
            refusals.append(f"{scope}: {error.error}")
            continue
        for row in rows:
            if row.token_uuid == token_uuid:
                return row
    raise VcoTokenOwnerError(
        "No scope lists the API token's row. " + "; ".join(refusals)
    )


async def _look_up(client: VcoClientProtocol) -> _Found:
    calls = _TokenOwnerCalls(client)
    token = client._token.get_secret_value()  # pyright: ignore[reportPrivateUsage]  # the client keeps its token private
    row = await _find_row(client, calls, token_uuid(token))
    for kind in _KINDS:
        if (match := kind.match(row)) is not None:
            break
    else:
        raise VcoTokenOwnerError(
            "The API token's row names no operator, MSP or enterprise user."
        )
    user = await kind.read_user(calls, match.owner_id)
    if user.id_ != match.owner_id:
        raise VcoTokenOwnerError(
            "The user read for the API token returned another user."
        )
    if row.network_id is None:
        raise VcoTokenOwnerError("The API token's row has no network.")
    owner = kind.owner_type(
        user_id=user.id_,
        username=user.username,
        email=user.email,
        first_name=user.first_name,
        last_name=user.last_name,
        role_id=user.role_id,
        role_name=user.role_name,
        network_id=row.network_id,
        **match.scope,
    )
    return _Found(owner, row)


@dataclass(slots=True)
class _Remembered:
    lock: Lock = field(default_factory=Lock)
    found: _Found | None = None


_REMEMBERED: Final[WeakKeyDictionary[VcoClientProtocol, _Remembered]] = (
    WeakKeyDictionary()
)


async def token_owner(client: VcoClientProtocol) -> TokenOwner:
    """The user *client*'s API token was created for, looked up once per client.

    Raises:
        VcoOperationError: the VCO refuses the token itself, as ``is_dead_token`` tells,
            or the read of its user.
        VcoTokenOwnerError: the owner cannot be found; the next call looks again.
    """
    return (await _found(client)).owner


async def token_details(client: VcoClientProtocol) -> ApiTokenDetails:
    """The owner, ID and lifetime of *client*'s API token, looked up once per client.

    Raises:
        VcoOperationError: the VCO refuses the token itself, as ``is_dead_token`` tells,
            or the read of its user.
        VcoTokenOwnerError: the owner cannot be found, or the VCO leaves out the
            token's ID or lifetime.
    """
    owner, row = await _found(client)
    match row:
        case ApiTokenRow(
            id_=int(token_id),
            created=datetime() as created,
            expiration=datetime() as expires,
        ):
            return ApiTokenDetails(owner, token_id, created, expires)
        case _:
            raise VcoTokenOwnerError(
                "The API token's row has no ID, creation or expiration time."
            )


async def _found(client: VcoClientProtocol) -> _Found:
    if isinstance(client, EnterpriseClient):
        client = client.whole
    remembered = _REMEMBERED.get(client)
    if remembered is None:
        remembered = _REMEMBERED[client] = _Remembered()
    async with remembered.lock:
        if remembered.found is None:
            remembered.found = await _look_up(client)
        return remembered.found
