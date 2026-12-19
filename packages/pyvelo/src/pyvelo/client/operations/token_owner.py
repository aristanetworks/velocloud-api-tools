"""The client's lookup of the user the API token belongs to."""

# The mixin's methods run on the client and keep the lookup's cache on it.
# pyright: reportPrivateUsage=false

from __future__ import annotations

import base64
import json
import uuid
from typing import TYPE_CHECKING, Final, Literal, NamedTuple, Protocol

from pyvelo.client._client_protocol import VcoClientBaseProtocol
from pyvelo.client.exceptions import VcoOperationError, VcoTokenOwnerError
from pyvelo.client.operations._tagging import ADMIN, domain_tag
from pyvelo.client.operations.enterprise import EnterpriseMixin
from pyvelo.client.operations.enterprise_proxy import EnterpriseProxyMixin
from pyvelo.client.operations.network import NetworkMixin
from pyvelo.client.schemas.api_token import (
    ApiTokenRow,
    EnterpriseOwner,
    GetUserById,
    MspOwner,
    OperatorOwner,
    TokenOwner,
    TokenOwnerRecord,
)
from pyvelo.client.schemas.enterprise import GetEnterpriseApiTokens
from pyvelo.client.schemas.enterprise_proxy import GetEnterpriseProxyApiTokens
from pyvelo.client.schemas.network import GetNetworkApiTokens

if TYPE_CHECKING:
    import asyncio
    from collections.abc import Callable

    from pydantic import SecretStr

_JWT_SEGMENTS: Final = 3


type UserReadMethod = Literal[
    "operatorUser/getOperatorUser",
    "enterpriseProxy/getEnterpriseProxyUser",
    "enterpriseUser/getEnterpriseUser",
]


class _Match(NamedTuple):
    owner_id: int
    scope: dict[str, int]


class _Kind(NamedTuple):
    owner_type: Callable[..., TokenOwner]
    read_method: UserReadMethod
    match: Callable[[ApiTokenRow], _Match | None]


def _match(owner_id: int | None, **scope: int | None) -> _Match | None:
    present = {name: value for name, value in scope.items() if value is not None}
    if owner_id is None or len(present) < len(scope):
        return None
    return _Match(owner_id, present)


_KINDS: Final[tuple[_Kind, ...]] = (
    _Kind(
        OperatorOwner,
        "operatorUser/getOperatorUser",
        lambda row: _match(row.created_for_operator_user_id),
    ),
    _Kind(
        MspOwner,
        "enterpriseProxy/getEnterpriseProxyUser",
        lambda row: _match(
            row.created_for_enterprise_user_id,
            enterprise_proxy_id=row.enterprise_proxy_id,
        ),
    ),
    _Kind(
        EnterpriseOwner,
        "enterpriseUser/getEnterpriseUser",
        lambda row: _match(
            row.created_for_enterprise_user_id, enterprise_id=row.enterprise_id
        ),
    ),
)


def _token_uuid(token: str) -> uuid.UUID:
    """The ``tokenUuid`` claim of the JWT *token*, or ``VcoTokenOwnerError``."""
    segments = token.rsplit(maxsplit=1)[-1].split(".")
    claim: object = None
    if len(segments) == _JWT_SEGMENTS:
        payload = segments[1] + "=" * (-len(segments[1]) % 4)
        try:
            claims: object = json.loads(base64.urlsafe_b64decode(payload))
        except ValueError:
            claims = None
        if isinstance(claims, dict):
            claim = claims.get("tokenUuid")
    try:
        if isinstance(claim, str):
            return uuid.UUID(claim)
    except ValueError:
        pass
    raise VcoTokenOwnerError("The API token has no tokenUuid claim that is a UUID.")


async def _find_row(client: _TokenOwnerClient, token_uuid: uuid.UUID) -> ApiTokenRow:
    refusals: list[str] = []
    for scope, read in (
        ("network", lambda: client.get_network_api_tokens(GetNetworkApiTokens())),
        (
            "enterpriseProxy",
            lambda: client.get_enterprise_proxy_api_tokens(
                GetEnterpriseProxyApiTokens()
            ),
        ),
        (
            "enterprise",
            lambda: client.get_enterprise_api_tokens(GetEnterpriseApiTokens()),
        ),
    ):
        try:
            rows = await read()
        except VcoOperationError as error:
            if error.code is None:
                raise
            refusals.append(f"{scope}: {error.error}")
            continue
        for row in rows:
            if row.token_uuid == token_uuid:
                return row
    raise VcoTokenOwnerError(
        "No scope lists the API token's row. " + "; ".join(refusals)
    )


async def _look_up(client: _TokenOwnerClient) -> TokenOwner:
    row = await _find_row(client, _token_uuid(client._token.get_secret_value()))
    for kind in _KINDS:
        if (match := kind.match(row)) is not None:
            break
    else:
        raise VcoTokenOwnerError(
            "The API token's row names no operator, MSP or enterprise user."
        )
    user = await client._read_owner_user(kind.read_method, match.owner_id)
    if user.id_ != match.owner_id:
        raise VcoTokenOwnerError(
            "The user read for the API token returned another user."
        )
    if row.network_id is None:
        raise VcoTokenOwnerError("The API token's row has no network.")
    return kind.owner_type(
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


class TokenOwnerMixin(Protocol):
    """The user the client's API token was created for."""

    _token: SecretStr
    _token_owner: TokenOwner | None = None
    _token_owner_lock: asyncio.Lock

    @domain_tag(ADMIN)
    async def token_owner(self: _TokenOwnerClient) -> TokenOwner:
        """The user the API token was created for, looked up once per client.

        Raises:
            VcoTokenOwnerError: the owner cannot be found; the next call looks again.
        """
        async with self._token_owner_lock:
            if self._token_owner is None:
                self._token_owner = await _look_up(self)
            return self._token_owner

    async def _read_owner_user(
        self: VcoClientBaseProtocol, method: UserReadMethod, user_id: int
    ) -> TokenOwnerRecord:
        return await self.portal(method, GetUserById(id_=user_id), TokenOwnerRecord)


class _TokenOwnerClient(
    VcoClientBaseProtocol,
    NetworkMixin,
    EnterpriseMixin,
    EnterpriseProxyMixin,
    TokenOwnerMixin,
    Protocol,
):
    """A client that has the operations the lookup uses."""
