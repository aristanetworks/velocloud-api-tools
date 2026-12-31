"""EnterpriseResolver: the enterprises a token can see, found by name or ID."""

from collections.abc import Awaitable, Callable
from typing import ClassVar, Final, override

from pydantic import MISSING

from pyvelo.client.exceptions import VcoOperationError, is_user_type_refusal
from pyvelo.client.groups.enterprise import enterprise_identity
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.core.identity import (
    EnterpriseId,
    EnterpriseIdentity,
    EnterpriseName,
    IdentityKey,
)
from pyvelo.resolvers.base import BaseResolver, ResolverContext


async def _of_the_operator(client: VcoClientProtocol) -> list[EnterpriseIdentity]:
    return [
        EnterpriseIdentity(row.id_, row.logical_id, row.name)
        for row in await client.network.get_network_enterprises()
    ]


async def _of_the_msp(client: VcoClientProtocol) -> list[EnterpriseIdentity]:
    return [
        EnterpriseIdentity(row.id_, row.logical_id, row.name)
        for row in await client.enterprise_proxy.get_enterprise_proxy_enterprises()
        if row.name is not None
        and row.name is not MISSING
        and row.logical_id is not None
        and row.logical_id is not MISSING
    ]


async def _of_the_enterprise(client: VcoClientProtocol) -> list[EnterpriseIdentity]:
    return [await enterprise_identity(client.enterprise, None)]


_READS: Final[
    tuple[Callable[[VcoClientProtocol], Awaitable[list[EnterpriseIdentity]]], ...]
] = (_of_the_operator, _of_the_msp, _of_the_enterprise)
"""One read for each type of user, in the order in which they are tried."""


async def _visible_enterprises(client: VcoClientProtocol) -> list[EnterpriseIdentity]:
    """The answer of the first read that is open to the token's type of user.

    When none is, the first refusal is raised.
    """
    refusals: list[VcoOperationError] = []
    for read in _READS:
        try:
            return await read(client)
        except VcoOperationError as error:
            if not is_user_type_refusal(error):
                raise
            refusals.append(error)
    raise refusals[0]


class EnterpriseResolver(BaseResolver[EnterpriseIdentity]):
    """Resolves an enterprise that the token can see, by its name or ID.

    ``load()`` reads every enterprise of the VCO for an operator's token, the MSP's
    own for an MSP's, and the one enterprise for an enterprise's. It reads one alone
    when the ``ResolverContext`` names it or the client is bound to it. An MSP's row
    without a name or a logical ID is left out.
    """

    identity_type: type[EnterpriseIdentity] = EnterpriseIdentity
    requires_load: ClassVar[bool] = True
    ambiguity_key: ClassVar[str] = "enterprise_id"

    @override
    def lookup_key(self, key: IdentityKey[EnterpriseIdentity]) -> EnterpriseIdentity:
        match key:
            case EnterpriseName(value=name):
                return self.lookup(name)
            case EnterpriseId(value=v):
                return self._by_key("enterprise_id", v)
            case _:
                raise TypeError(f"Unsupported key type: {type(key).__name__}")

    @override
    async def _load(self, context: ResolverContext) -> None:
        group = self._client.enterprise
        enterprise_id = (
            group.enterprise_id
            if context.enterprise_id is None
            else context.enterprise_id
        )
        identities = (
            await _visible_enterprises(self._client)
            if enterprise_id is None
            else [await enterprise_identity(group, enterprise_id)]
        )
        self._clear()
        for identity in identities:
            self._register(
                identity.name,
                identity,
                enterprise_id=identity.enterprise_id,
                logical_id=identity.logical_id,
            )
