"""LicenseResolver — resolves license names/SKUs to LicenseIdentity via VCO API."""

from typing import ClassVar, override

from pydantic import MISSING

from pyvelo.client.schemas.license import GetEnterpriseEdgeLicenses
from pyvelo.core.identity import (
    IdentityKey,
    LicenseId,
    LicenseIdentity,
    LicenseName,
    LicenseSku,
)
from pyvelo.resolvers.base import BaseResolver, ResolverContext


class LicenseResolver(BaseResolver[LicenseIdentity]):
    """Resolves a license identifier to a :class:`LicenseIdentity`.

    Accepts:
        - :class:`LicenseName`: human-readable license name.
        - :class:`LicenseSku`: vendor SKU string.
        - :class:`LicenseId`: numeric VCO license ID.

    Loads via ``license/getEnterpriseEdgeLicenses``.
    """

    identity_type: type[LicenseIdentity] = LicenseIdentity
    ambiguity_key: ClassVar[str] = "id"

    @override
    def lookup_key(self, key: IdentityKey[LicenseIdentity]) -> LicenseIdentity:
        match key:
            case LicenseName(value=name):
                return self.lookup(name)
            case LicenseSku(value=v):
                return self._by_key("sku", v)
            case LicenseId(value=v):
                return self._by_key("id", v)
            case _:
                raise TypeError(f"Unsupported key type: {type(key).__name__}")

    @override
    async def _load(self, context: ResolverContext) -> None:
        request = GetEnterpriseEdgeLicenses()
        if context.enterprise_id is not None:
            request.enterprise_id = context.enterprise_id

        licenses = await self._client.license.get_enterprise_edge_licenses.send(request)

        self._clear()

        for lic in licenses:
            name = lic.name
            if name is MISSING or name is None:
                continue
            lic_id = lic.id_
            if lic_id is MISSING or lic_id is None:
                continue
            license_id = lic.license_id
            if license_id is MISSING or license_id is None:
                continue
            sku = lic.sku
            if sku is MISSING or sku is None:
                continue

            identity = LicenseIdentity(
                name=name,
                id=lic_id,
                license_id=license_id,
                sku=sku,
            )
            self._register(name, identity, id=lic_id, license_id=license_id, sku=sku)
