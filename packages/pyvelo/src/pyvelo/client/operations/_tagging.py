"""Domain tagging for VCO API operations, and the VCO method an operation sends.

Tags are stored as a ``set[str]`` on the function attribute
``__pyvelo_domain_tags__`` and read by pyvelo-mcp during tool discovery.

"""

from __future__ import annotations

from collections.abc import Callable
from typing import Final, Protocol, cast

from pyvelo.core.versions import EVERY_VERSION, Availability, FeatureRelease

# ---------------------------------------------------------------------------
# Domain tag constants
# ---------------------------------------------------------------------------
ADMIN: str = "admin"
COMMON: str = "common"
CONFIG: str = "config"
EDGE: str = "edge"
EVENTS: str = "events"
PM_QOE: str = "pm_qoe"
PM_FLOW: str = "pm_flow"
PM_HEALTH: str = "pm_health"
SECURITY: str = "security"
SYSTEM: str = "system"


class _Tagged(Protocol):
    __pyvelo_domain_tags__: set[str]


def domain_tag[F: Callable[..., object]](*tags: str) -> Callable[[F], F]:
    """Mark a method with one or more domain tags.

    Usage::

        @domain_tag("pm_qoe")
        async def get_edge_link_metrics(self, request):
            ...

        @domain_tag("security", "pm_health")
        async def get_edge_firewall_idps_metrics(self, request):
            ...
    """

    def decorator(fn: F) -> F:
        cast("_Tagged", fn).__pyvelo_domain_tags__ = set(tags)
        return fn

    return decorator


def get_domain_tags(fn: Callable[..., object]) -> set[str] | None:
    """Read domain tags from a decorated function, or None if untagged."""
    return cast("set[str] | None", getattr(fn, "__pyvelo_domain_tags__", None))


_VCO_METHOD: Final = "__pyvelo_vco_method__"
_AVAILABILITY: Final = "__pyvelo_availability__"


def vco_method[**P, R](
    name: str,
    *,
    since: FeatureRelease | None = None,
    removed_in: FeatureRelease | None = None,
) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """Declare *name*, as ``group/method``, as the VCO method the operation sends.

    *since* is the first feature release with the method and *removed_in* the first
    without it; None leaves that side unbounded.
    """
    availability = Availability(since, removed_in)

    def decorator(operation: Callable[P, R]) -> Callable[P, R]:
        setattr(operation, _VCO_METHOD, name)
        setattr(operation, _AVAILABILITY, availability)
        return operation

    return decorator


def vco_method_of(operation: Callable[..., object]) -> str:
    """The VCO method *operation* sends, as its ``vco_method`` declares."""
    name: object = getattr(operation, _VCO_METHOD, None)
    if not isinstance(name, str):
        raise TypeError(f"{operation!r} declares no VCO method")
    return name


def availability_of(operation: Callable[..., object]) -> Availability:
    """The VCO versions with the method *operation* sends; every one when undeclared."""
    found: object = getattr(operation, _AVAILABILITY, EVERY_VERSION)
    if not isinstance(found, Availability):
        raise TypeError(f"{operation!r} holds no availability")
    return found
