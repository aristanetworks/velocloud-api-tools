"""ProfileResolver — resolves profile names to ProfileIdentity via VCO API."""

from collections.abc import Iterable
from typing import ClassVar, override
from uuid import UUID

from pydantic import MISSING

from pyvelo.client.schemas.profiles import GetEnterpriseConfigurations
from pyvelo.core.identity import IdentityKey, ProfileId, ProfileIdentity, ProfileName
from pyvelo.core.json import Json
from pyvelo.resolvers._listing import entries
from pyvelo.resolvers.base import BaseResolver, ResolverContext


class ProfileResolver(BaseResolver[ProfileIdentity]):
    """Resolves a profile identifier to a :class:`ProfileIdentity`.

    Accepts:
        - :class:`ProfileName`: human-readable profile name (exact or case-insensitive).
        - :class:`ProfileId`: numeric VCO configuration ID.

    Loads via ``enterprise/getEnterpriseConfigurations``.
    """

    identity_type: type[ProfileIdentity] = ProfileIdentity
    ambiguity_key: ClassVar[str] = "id"

    @override
    def lookup_key(self, key: IdentityKey[ProfileIdentity]) -> ProfileIdentity:
        match key:
            case ProfileName(value=name):
                return self.lookup(name)
            case ProfileId(value=v):
                return self._by_key("id", v)
            case _:
                raise TypeError(f"Unsupported key type: {type(key).__name__}")

    @override
    async def _load(self, context: ResolverContext) -> None:
        request = GetEnterpriseConfigurations()
        if context.enterprise_id is not None:
            request.enterprise_id = context.enterprise_id

        profiles = await self._client.get_enterprise_configurations(request)

        self._clear()

        for profile in profiles:
            name = profile.name
            profile_id = profile.id_
            if profile_id is None or profile_id is MISSING:
                continue
            self._add(
                name,
                profile_id,
                None if profile.logical_id is MISSING else profile.logical_id,
            )

    def seed(self, rows: Iterable[Json]) -> None:
        """Register profile listing rows without another read."""
        self._clear()
        for entry in entries(rows):
            self._add(entry.name, entry.number, entry.logical)
        self._mark_loaded()

    def _add(self, name: str, profile_id: int, logical_id: UUID | None) -> None:
        self._register(
            name, ProfileIdentity(name, profile_id, logical_id), id=profile_id
        )
