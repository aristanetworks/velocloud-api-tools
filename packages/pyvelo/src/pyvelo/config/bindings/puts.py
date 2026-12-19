"""The registered puts, each paired with a registered binding, in registry order.

Put: writes one field's user-model value back into a profile's or edge's wire JSON,
    paired with the binding that reads it; it returns a new wire and leaves the input.
Segment put: as a put, for a segment binding; it writes only the segments named.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final

from pyvelo.config.bindings import (
    ADDRESS_GROUP,
    EDGE,
    EDGE_SEGMENT,
    PROFILE,
    PROFILE_SEGMENT,
    SERVICE_GROUP,
)
from pyvelo.config.bindings.address_group_put import (
    put_address_group_domains,
    put_address_group_prefixes,
)
from pyvelo.config.bindings.base import Binding, SegmentBinding
from pyvelo.config.bindings.bgp_get import BGP
from pyvelo.config.bindings.bgp_put import put_bgp
from pyvelo.config.bindings.business_policy_get import (
    BUSINESS_POLICY,
    DEFAULT_RULE_ACTIONS,
)
from pyvelo.config.bindings.business_policy_put import (
    put_business_policy,
    put_default_rules,
)
from pyvelo.config.bindings.cloud_security_get import CLOUD_SECURITY
from pyvelo.config.bindings.cloud_security_put import put_cloud_security
from pyvelo.config.bindings.desired import Desired
from pyvelo.config.bindings.edge_interfaces_get import EDGE_INTERFACES
from pyvelo.config.bindings.edge_interfaces_put import put_edge_interfaces
from pyvelo.config.bindings.edge_vlans_get import EDGE_VLANS
from pyvelo.config.bindings.edge_vlans_put import put_edge_vlans
from pyvelo.config.bindings.firewall_get import FIREWALL
from pyvelo.config.bindings.firewall_put import put_firewall
from pyvelo.config.bindings.interfaces_get import INTERFACES
from pyvelo.config.bindings.interfaces_put import put_models
from pyvelo.config.bindings.resources_get import (
    ADDRESS_GROUP_DOMAINS,
    ADDRESS_GROUP_PREFIXES,
)
from pyvelo.config.bindings.service_group_wire import (
    SERVICE_GROUP_ICMP,
    SERVICE_GROUP_ICMPV6,
    SERVICE_GROUP_TCP,
    SERVICE_GROUP_UDP,
    put_service_group_icmp,
    put_service_group_icmpv6,
    put_service_group_tcp,
    put_service_group_udp,
)
from pyvelo.config.bindings.vlans_get import VLANS
from pyvelo.config.bindings.vlans_put import put_vlans
from pyvelo.config.bindings.vpn_get import VPN
from pyvelo.config.bindings.vpn_put import put_vpn
from pyvelo.config.bindings.wan_links_get import WAN_LINKS
from pyvelo.config.bindings.wan_links_put import put_wan_links
from pyvelo.config.snapshot import EdgeWire, ProfileWire
from pyvelo.core.json import Json


@dataclass(frozen=True)
class Put[W, T]:
    """Writes one field's value back into the slice *binding* reads."""

    binding: Binding[W, T]
    put: Callable[[W, T, Desired], W]


@dataclass(frozen=True)
class SegmentPut[W, T]:
    """Writes one field of each segment named back into the slice *binding* reads."""

    binding: SegmentBinding[W, T]
    put: Callable[[W, Mapping[str, T], Desired], W]


def checked_puts[P: (Put[Any, Any], SegmentPut[Any, Any])](
    puts: tuple[P, ...], registry: tuple[object, ...]
) -> tuple[P, ...]:
    """*puts*, or ValueError if a binding is unregistered, repeated or out of order."""
    problems: list[str] = []
    last = -1
    seen: set[str] = set()
    for put in puts:
        field = put.binding.field
        if put.binding not in registry:
            problems.append(f"{field!r} is not a registered binding")
            continue
        if field in seen:
            problems.append(f"{field!r} is put twice")
        elif (place := registry.index(put.binding)) < last:
            problems.append(f"{field!r} is put out of registry order")
        else:
            last = place
        seen.add(field)
    if problems:
        raise ValueError(f"puts: {'; '.join(problems)}")
    return puts


VLANS_PUT: Final = Put(VLANS, put_vlans)
INTERFACES_PUT: Final = Put(INTERFACES, put_models)
EDGE_VLANS_PUT: Final = Put(EDGE_VLANS, put_edge_vlans)
EDGE_INTERFACES_PUT: Final = Put(EDGE_INTERFACES, put_edge_interfaces)
WAN_LINKS_PUT: Final = Put(WAN_LINKS, put_wan_links)
BGP_PUT: Final = SegmentPut(BGP, put_bgp)
VPN_PUT: Final = SegmentPut(VPN, put_vpn)
CLOUD_SECURITY_PUT: Final = SegmentPut(CLOUD_SECURITY, put_cloud_security)
FIREWALL_PUT: Final = SegmentPut(FIREWALL, put_firewall)
BUSINESS_POLICY_PUT: Final = SegmentPut(BUSINESS_POLICY, put_business_policy)
DEFAULT_RULE_ACTIONS_PUT: Final = SegmentPut(DEFAULT_RULE_ACTIONS, put_default_rules)
ADDRESS_GROUP_PREFIXES_PUT: Final = Put(
    ADDRESS_GROUP_PREFIXES, put_address_group_prefixes
)
ADDRESS_GROUP_DOMAINS_PUT: Final = Put(ADDRESS_GROUP_DOMAINS, put_address_group_domains)

PROFILE_PUTS: Final[tuple[Put[ProfileWire, Any], ...]] = checked_puts(
    (VLANS_PUT, INTERFACES_PUT), PROFILE
)
PROFILE_SEGMENT_PUTS: Final[tuple[SegmentPut[ProfileWire, Any], ...]] = checked_puts(
    (
        VPN_PUT,
        CLOUD_SECURITY_PUT,
        FIREWALL_PUT,
        BUSINESS_POLICY_PUT,
        DEFAULT_RULE_ACTIONS_PUT,
    ),
    PROFILE_SEGMENT,
)
EDGE_PUTS: Final[tuple[Put[EdgeWire, Any], ...]] = checked_puts(
    (EDGE_VLANS_PUT, EDGE_INTERFACES_PUT, WAN_LINKS_PUT), EDGE
)
EDGE_SEGMENT_PUTS: Final[tuple[SegmentPut[EdgeWire, Any], ...]] = checked_puts(
    (BGP_PUT,), EDGE_SEGMENT
)
ADDRESS_GROUP_PUTS: Final[tuple[Put[dict[str, Json], Any], ...]] = checked_puts(
    (ADDRESS_GROUP_PREFIXES_PUT, ADDRESS_GROUP_DOMAINS_PUT), ADDRESS_GROUP
)
SERVICE_GROUP_PUTS: Final[tuple[Put[dict[str, Json], Any], ...]] = checked_puts(
    (
        Put(SERVICE_GROUP_TCP, put_service_group_tcp),
        Put(SERVICE_GROUP_UDP, put_service_group_udp),
        Put(SERVICE_GROUP_ICMP, put_service_group_icmp),
        Put(SERVICE_GROUP_ICMPV6, put_service_group_icmpv6),
    ),
    SERVICE_GROUP,
)
ALL_PUTS: Final[tuple[Put[Any, Any] | SegmentPut[Any, Any], ...]] = (
    *PROFILE_PUTS,
    *PROFILE_SEGMENT_PUTS,
    *EDGE_PUTS,
    *EDGE_SEGMENT_PUTS,
    *ADDRESS_GROUP_PUTS,
    *SERVICE_GROUP_PUTS,
)
