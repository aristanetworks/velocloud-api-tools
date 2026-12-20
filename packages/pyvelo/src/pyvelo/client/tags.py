"""Domain tags for tool discovery."""

from typing import Final, Literal

type DomainTag = Literal[
    "admin",
    "common",
    "config",
    "edge",
    "events",
    "pm_qoe",
    "pm_flow",
    "pm_health",
    "security",
    "system",
]

ADMIN: Final[DomainTag] = "admin"
COMMON: Final[DomainTag] = "common"
CONFIG: Final[DomainTag] = "config"
EDGE: Final[DomainTag] = "edge"
EVENTS: Final[DomainTag] = "events"
PM_QOE: Final[DomainTag] = "pm_qoe"
PM_FLOW: Final[DomainTag] = "pm_flow"
PM_HEALTH: Final[DomainTag] = "pm_health"
SECURITY: Final[DomainTag] = "security"
SYSTEM: Final[DomainTag] = "system"
