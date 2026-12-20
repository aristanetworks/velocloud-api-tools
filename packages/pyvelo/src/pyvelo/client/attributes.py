"""Semantics that a request and its response models cannot express."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Final, Literal

from pyvelo.client.tags import DomainTag
from pyvelo.core.entities import Entity

type Anchor = Literal["operator", "partner", "enterprise", "profile", "edge", "gateway"]
type DataKind = Literal[
    "inventory",
    "configuration",
    "status",
    "metrics",
    "series",
    "events",
    "catalog",
    "access",
    "action",
]
type Topic = Literal[
    "overlay",
    "routing",
    "security",
    "applications",
    "services",
    "platform",
    "access",
    "alerts",
    "partner",
]
type Effect = Literal["read", "create", "update", "delete", "action", "dynamic"]
type Time = Literal["now", "interval", "bucketed"]


@dataclass(frozen=True, slots=True, kw_only=True)
class OperationAttributes:
    """The subject, purpose and effects of one public or internal operation."""

    entity: Entity
    kind: DataKind
    effect: Effect
    topics: frozenset[Topic]
    anchor: Anchor | None = None
    summary: bool = False
    destructive: bool = False
    idempotent: bool | None = None
    audience: Literal["operator", "partner", "enterprise"] | None = None
    time: Time | None = None


def read(  # noqa: PLR0913 (independent dimensions of a read)
    entity: Entity,
    kind: DataKind,
    topic: Topic,
    *other_topics: Topic,
    anchor: Anchor | None = None,
    summary: bool = False,
    time: Time | None = None,
) -> OperationAttributes:
    """Describe a read with at least one domain topic."""
    return OperationAttributes(
        entity=entity,
        kind=kind,
        effect="read",
        topics=frozenset((topic, *other_topics)),
        anchor=anchor,
        summary=summary,
        time=time,
    )


ALERT_CONFIGURATION_READ: Final = read("alert", "configuration", "alerts")
API_TOKEN_ACCESS_READ: Final = read("api_token", "access", "access")
APP_CATALOG_READ: Final = read("app", "catalog", "applications")
CERTIFICATE_INVENTORY_READ: Final = read("certificate", "inventory", "security")
CONFIGURATION_READ: Final = read("configuration", "configuration", "platform")
ENTERPRISE_INVENTORY_READ: Final = read("enterprise", "inventory", "platform")
GATEWAY_INVENTORY_READ: Final = read("gateway", "inventory", "platform")
LINK_SERIES_READ: Final = read("link", "series", "overlay")
MODULE_CONFIGURATION_READ: Final = read("module", "configuration", "platform")
PARTNER_MIGRATION_STATUS_READ: Final = read("migration", "status", "partner")
PLATFORM_MIGRATION_STATUS_READ: Final = read("migration", "status", "platform")
PROFILE_CONFIGURATION_READ: Final = read("profile", "configuration", "platform")
PROPERTY_CONFIGURATION_READ: Final = read("property", "configuration", "platform")
ROLE_ACCESS_READ: Final = read("role", "access", "access")
ROUTE_CONFIGURATION_READ: Final = read("route", "configuration", "routing")
SYSTEM_STATUS_READ: Final = read("system", "status", "platform")
USER_ACCESS_READ: Final = read("user", "access", "access")
USER_STATUS_READ: Final = read("user", "status", "access")


@dataclass(frozen=True, slots=True)
class Helper:
    """Declared metadata of a composite operation."""

    attributes: OperationAttributes
    tags: frozenset[DomainTag]


_NO_TAGS: Final[frozenset[DomainTag]] = frozenset()


def helper[F: Callable[..., object]](
    attributes: OperationAttributes,
    *,
    tags: frozenset[DomainTag] = _NO_TAGS,
) -> Callable[[F], F]:
    """Describe a composition without assigning it a fictitious wire method."""

    def decorate(fn: F) -> F:
        vars(fn)["__pyvelo_helper__"] = Helper(attributes, tags)
        return fn

    return decorate
