"""EnterpriseResolver: the enterprise the client reads, found by name or ID."""

import uuid
from typing import ClassVar, override

from pydantic import MISSING

from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.enterprise import GetEnterprise
from pyvelo.core.identity import (
    EnterpriseId,
    EnterpriseIdentity,
    EnterpriseName,
    IdentityKey,
)
from pyvelo.resolvers.base import BaseResolver, ResolverContext


class EnterpriseResolver(BaseResolver[EnterpriseIdentity]):
    """Resolves the one enterprise read through ``enterprise/getEnterprise``."""

    identity_type: type[EnterpriseIdentity] = EnterpriseIdentity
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
        request = GetEnterprise()
        if context.enterprise_id is not None:
            request.enterprise_id = context.enterprise_id
        enterprise = await self._client.enterprise.get_enterprise.send(request)
        logical_id = enterprise.logical_id
        if logical_id is None or logical_id is MISSING:
            raise VcoOperationError(
                "enterprise/getEnterprise",
                f"enterprise {enterprise.name!r} has no logical ID",
            )
        self._clear()
        identity = EnterpriseIdentity(enterprise.id_, logical_id, enterprise.name)
        self._register(enterprise.name, identity, enterprise_id=enterprise.id_)


async def enterprise_logical_id(
    client: VcoClientProtocol, enterprise_id: int | None
) -> uuid.UUID:
    """The logical ID of the enterprise *enterprise_id*, or of the session's own."""
    resolver = EnterpriseResolver(client)
    await resolver.load(ResolverContext(enterprise_id=enterprise_id))
    (identity,) = resolver.identities()
    return identity.logical_id
