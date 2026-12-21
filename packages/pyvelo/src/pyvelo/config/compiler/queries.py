"""Project inventory and per-owner requests before reading any configuration."""

from typing import Protocol

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.config.compiler import read_registry
from pyvelo.config.compiler.compose import Intent
from pyvelo.config.compiler.coverage import Need, ReadScope
from pyvelo.config.compiler.envelopes import Capabilities, PageBatch
from pyvelo.config.compiler.keys import Subject, Tenant
from pyvelo.core.identity import EdgeId, ProfileId


class Reader(Protocol):
    """A scoped source of lossless responses."""

    @property
    def client(self) -> VcoClientProtocol:
        """The client used by offline resolver copies."""
        ...

    async def establish(self, tenant: Tenant) -> Capabilities:
        """Verify identity and pin the release before enumeration."""
        ...

    async def fetch(self, need: Need) -> PageBatch:
        """Exhaust a single request and report actual coverage."""
        ...


def inventory_needs(tenant: Tenant, scope: ReadScope | None = None) -> tuple[Need, ...]:
    """Complete owner, assignment and reference populations."""
    needs: list[Need] = []
    for feature in read_registry.read_features():
        needs.extend(
            Need(tenant, reader.population, fields=reader.fields)
            for reader in feature.inventory
        )
        if feature.additional:
            needs.extend(feature.additional(tenant))
    return tuple(n for n in needs if scope is None or scope.needs(n))


def requirements(intent: Intent, subjects: tuple[Subject, ...]) -> tuple[Need, ...]:
    """Require a verified tenant anchor even for an unbound contribution."""
    if not subjects or intent.target is None:
        raise ValueError("A verified tenant is required")
    tenant = subjects[0].tenant
    if intent.target.connection != tenant.connection_key or any(
        s.tenant != tenant for s in subjects
    ):
        raise ValueError("Wrong tenant")
    return inventory_needs(tenant)


def module_need(tenant: Tenant, owner: ProfileId | EdgeId) -> Need:
    """An owner's complete stored configuration and associations."""
    return Need(
        tenant,
        "modules" if isinstance(owner, ProfileId) else "stacks",
        parent=owner,
        fields=frozenset({"modules", "refs"}),
        families=frozenset(
            family
            for feature in read_registry.read_features()
            for family in feature.families
        ),
        purpose="uses",
    )


def operation_need(request: Need) -> Need:
    """Return the coverage offered by the corresponding unfiltered operation."""
    if isinstance(request.parent, (ProfileId, EdgeId)):
        actual = module_need(request.tenant, request.parent)
        if actual.population == request.population:
            return actual
    else:
        for actual in inventory_needs(request.tenant):
            if actual.membership == request.membership:
                return actual
    raise ValueError("Unsupported population or parent")
