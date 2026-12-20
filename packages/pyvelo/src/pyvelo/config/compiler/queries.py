"""Project inventory and per-owner requests before reading any configuration."""

from typing import Protocol

from pyvelo.client.enums.enterprise import EnterpriseServiceType
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.config.compiler.compose import Intent
from pyvelo.config.compiler.coverage import Need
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


def inventory_needs(tenant: Tenant) -> tuple[Need, ...]:
    """Complete owner, assignment and reference populations."""
    return (
        Need(tenant, "profiles"),
        Need(tenant, "edges", fields=frozenset({"identity", "assignment", "family"})),
        Need(tenant, "segments"),
        Need(tenant, "address_groups", fields=frozenset({"identity", "entries"})),
        Need(tenant, "service_groups", fields=frozenset({"identity", "entries"})),
        *(
            Need(
                tenant,
                "services",
                parent=kind,
                fields=frozenset({"identity", "configurations"}),
                families=frozenset({"services"}),
                purpose="uses",
            )
            for kind in (
                EnterpriseServiceType.EDGE_HUB,
                EnterpriseServiceType.CLOUD_SECURITY_SERVICE,
            )
        ),
    )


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
        families=frozenset({"firewall", "qos", "lan"}),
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
