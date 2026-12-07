"""One resolver for every enterprise object group type."""

import uuid
from collections.abc import Iterable, Mapping
from typing import Any, ClassVar, Protocol, cast, override

from pyvelo.client.schemas.enterprise import ObjectGroupsRequest
from pyvelo.config.resolver import BaseResolver, ResolverContext
from pyvelo.core.identity import IdentityKey
from pyvelo.engine.json import Json, is_dict


class GroupIdentity(Protocol):
    """An identity made of a name, an ``id`` and a logical ID."""

    def __init__(self, name: str, id_: int, logical_id: uuid.UUID, /) -> None:  # noqa: D107 (protocol signature)
        ...


class ObjectGroupResolver[I: GroupIdentity](BaseResolver[I]):
    """Resolves object groups of one type by name, ``id`` or logical ID."""

    request: ClassVar[type[ObjectGroupsRequest]]
    keys: ClassVar[Mapping[type[IdentityKey[Any]], str]]

    @override
    def lookup_key(self, key: IdentityKey[I]) -> I:
        attribute = self.keys.get(type(key))
        if attribute is None:
            raise TypeError(f"Unsupported key type: {type(key).__name__}")
        value = cast("Any", key).value
        if attribute == "name":
            return self.lookup(value)
        return self._by_key(attribute, value)

    @property
    def type_text(self) -> str | None:
        """The ``type`` its listing request asks for."""
        text: object = getattr(self.request(), "type_", None)
        return text if isinstance(text, str) else None

    def seed(self, rows: Iterable[Json]) -> None:
        """Load from listing rows already read, without asking the VCO again."""
        self._clear()
        for row in rows:
            if not is_dict(row):
                continue
            name, held, logical = row.get("name"), row.get("id"), row.get("logicalId")
            if (
                isinstance(name, str)
                and isinstance(held, int)
                and isinstance(logical, str)
            ):
                self._add(name, held, uuid.UUID(logical))
        self._mark_loaded()

    @override
    async def _load(self, context: ResolverContext) -> None:
        request = self.request()
        if context.enterprise_id is not None:
            request.enterprise_id = context.enterprise_id

        groups = await self._client.get_object_groups(request)

        self._clear()

        for group in groups:
            self._add(group.name, group.id_, group.logical_id)

    def _add(self, name: str, held: int, logical_id: uuid.UUID) -> None:
        identity = self.identity_type(name, held, logical_id)
        self._register(name, identity, id=held, logical_id=logical_id)
