"""One resolver for every enterprise object group type."""

from collections.abc import Mapping
from typing import ClassVar, override

from pyvelo.client.schemas.enterprise import ObjectGroupsRequest
from pyvelo.config.resolver import BaseResolver, ResolverContext
from pyvelo.core.identity import IdentityKey


class ObjectGroupResolver[I](BaseResolver[I]):
    """Resolves object groups of one type by name, ``id`` or logical ID."""

    request: ClassVar[type[ObjectGroupsRequest]]  # pyright: ignore[reportUninitializedInstanceVariable]
    keys: ClassVar[Mapping[type, str]]  # pyright: ignore[reportUninitializedInstanceVariable]

    @override
    def lookup_key(self, key: IdentityKey[I]) -> I:
        attribute = self.keys.get(type(key))
        if attribute is None:
            raise TypeError(f"Unsupported key type: {type(key).__name__}")
        value = getattr(key, "value")  # noqa: B009 (every key class carries its value)
        if attribute == "name":
            return self.lookup(value)
        return self._by_key(attribute, value)

    @override
    async def _load(self, context: ResolverContext) -> None:
        request = self.request()
        if context.enterprise_id is not None:
            request.enterprise_id = context.enterprise_id

        groups = await self._client.get_object_groups(request)  # pyright: ignore[reportCallIssue, reportArgumentType] (the request class is chosen per subclass)

        self._clear()

        for group in groups:
            identity = self.identity_type(group.name, group.id_, group.logical_id)  # pyright: ignore[reportCallIssue] (every identity is name, id, logical_id)
            self._register(
                group.name, identity, id=group.id_, logical_id=group.logical_id
            )
