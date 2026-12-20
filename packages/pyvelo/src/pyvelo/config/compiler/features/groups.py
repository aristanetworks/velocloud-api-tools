"""Join typed object-group identities independently for each source occurrence."""

from uuid import UUID

from pyvelo.config.compiler.graph import Domain, Unresolved
from pyvelo.config.compiler.keys import External
from pyvelo.config.compiler.resolver_view import ResolverView
from pyvelo.core.identity import (
    AddressGroupId,
    AddressGroupLogicalId,
    ResolutionError,
    ServiceGroupId,
    ServiceGroupLogicalId,
)
from pyvelo.core.json import Json, whole


def logical_id(value: Json) -> UUID | None:
    """Malformed tokens are unresolved evidence."""
    if isinstance(value, str):
        try:
            return UUID(value)
        except ValueError:
            return None
    return None


def group(
    view: ResolverView, domain: Domain, token: Json, *, association: bool
) -> External | Unresolved:
    """Rule tokens are UUIDs, association targets are object IDs."""
    key = whole(token) if association else logical_id(token)
    try:
        if domain == "address_groups":
            if isinstance(key, UUID):
                return External(
                    view.tenant,
                    view.address_groups.lookup_key(AddressGroupLogicalId(key)),
                )
            if key is not None:
                return External(
                    view.tenant, view.address_groups.lookup_key(AddressGroupId(key))
                )
        elif isinstance(key, UUID):
            return External(
                view.tenant, view.service_groups.lookup_key(ServiceGroupLogicalId(key))
            )
        elif key is not None:
            return External(
                view.tenant, view.service_groups.lookup_key(ServiceGroupId(key))
            )
    except ResolutionError:
        return Unresolved(domain, key)
    return Unresolved(domain, None)
