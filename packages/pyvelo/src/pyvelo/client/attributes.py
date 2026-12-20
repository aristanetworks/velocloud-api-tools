"""Semantics that a request and its response models cannot express."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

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


def helper[F: Callable[..., object]](
    attributes: OperationAttributes,
    *,
    tags: frozenset[str] | None = None,
) -> Callable[[F], F]:
    """Describe a composition without assigning it a fictitious wire method."""

    def decorate(fn: F) -> F:
        vars(fn)["__pyvelo_helper__"] = attributes
        vars(fn)["__pyvelo_domain_tags__"] = tags or frozenset()
        return fn

    return decorate
