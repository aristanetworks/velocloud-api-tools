"""NetworkServiceResolver: resolves a network service of an enterprise by name or ID."""

from typing import ClassVar, override

from pyvelo.client.schemas.enterprise import GetEnterpriseServices
from pyvelo.core.identity import (
    IdentityKey,
    NetworkServiceIdentity,
    NetworkServiceLogicalId,
    NetworkServiceName,
    NetworkServiceObjectId,
    ResolutionError,
    resolution_error,
)
from pyvelo.resolvers.base import BaseResolver, ResolverContext


class NetworkServiceResolver(BaseResolver[NetworkServiceIdentity]):
    """Resolves a network service to a :class:`NetworkServiceIdentity`.

    Accepts:
        - :class:`NetworkServiceName`: the service's name.
        - :class:`NetworkServiceLogicalId`: its UUID logical ID.
        - :class:`NetworkServiceObjectId`: its numeric VCO object ID.

    A service is not found until ``load()`` has read every service of the
    enterprise from ``enterprise/getEnterpriseServices``, scoped to the
    enterprise of the :class:`ResolverContext`; before that the lookups raise
    ``ResolverNotLoadedError``. Services of different types may share a
    name, so a name that two services hold is refused with a message that asks
    for the logical ID, which every service has alone.
    """

    identity_type: type[NetworkServiceIdentity] = NetworkServiceIdentity
    requires_load: ClassVar[bool] = True

    @override
    def lookup(self, name: str) -> NetworkServiceIdentity:
        self._require_loaded()
        named = self._named(name)
        if len(named) == 1:
            return named[0]
        if not named:
            raise resolution_error(NetworkServiceIdentity, name, self._by_name.keys())
        listed = ", ".join(
            f"a service of type {s.type_!r} ({s.logical_id})" for s in named
        )
        raise ResolutionError(
            name=name,
            identity_type=NetworkServiceIdentity,
            candidates=[str(s.logical_id) for s in named],
            message=(
                f"Several network services are named {name!r}: {listed}. "
                "Give the logical ID of the one you mean instead of its name."
            ),
        )

    @override
    def lookup_key(
        self, key: IdentityKey[NetworkServiceIdentity]
    ) -> NetworkServiceIdentity:
        self._require_loaded()
        match key:
            case NetworkServiceName(value=name):
                return self.lookup(name)
            case NetworkServiceLogicalId(value=v):
                return self._by_key("logical_id", v)
            case NetworkServiceObjectId(value=v):
                return self._by_key("object_id", v)
            case _:
                raise TypeError(f"Unsupported key type: {type(key).__name__}")

    @override
    async def _load(self, context: ResolverContext) -> None:
        """Fetch every service of the enterprise and populate the lookup tables."""
        request = GetEnterpriseServices()
        if context.enterprise_id is not None:
            request.enterprise_id = context.enterprise_id

        summaries = await self._client.get_enterprise_service_summaries(request)

        self._clear()
        for summary in summaries:
            identity = NetworkServiceIdentity(
                name=summary.name,
                logical_id=summary.logical_id,
                object_id=summary.id_,
                type_=summary.type_,
                address_family=_address_family(summary.data),
            )
            self._register(
                summary.name,
                identity,
                logical_id=summary.logical_id,
                object_id=summary.id_,
            )


def _address_family(data: object) -> str | None:
    """The ``addressFamily`` text of a service's data, if it holds one."""
    found: object = data.get("addressFamily") if isinstance(data, dict) else None
    return found if isinstance(found, str) else None
