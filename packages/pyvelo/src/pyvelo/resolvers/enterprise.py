"""EnterpriseResolver: the enterprise the client reads, found by name or ID."""

from typing import ClassVar, override

from pyvelo.client.groups.enterprise import enterprise_identity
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
        identity = await enterprise_identity(
            self._client.enterprise, context.enterprise_id
        )
        self._clear()
        self._register(identity.name, identity, enterprise_id=identity.enterprise_id)
