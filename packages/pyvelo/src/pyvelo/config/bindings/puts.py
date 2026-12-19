"""The registered puts, each paired with a registered binding, in registry order.

Put: writes one field's user-model value back into a profile's or edge's wire JSON,
    paired with the binding that reads it; it returns a new wire and leaves the input.
Segment put: as a put, for a keyed binding in a segment registry; it writes only the
    segments named.
LAN put: writes one field of an edge's LAN (its VLANs, ports and overrides) as a step
    of one edit of its device settings, read from one reading of the wire as fetched;
    the steps of one write share that edit.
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
from pyvelo.config.bindings.base import (
    FieldReader,
    KeyedBinding,
)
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
from pyvelo.config.bindings.edge_lan import (
    EDGE_INTERFACES,
    EDGE_OVERRIDES,
    EDGE_VLANS,
    LOCAL_VLANS,
    EdgeLan,
    EdgeReadingField,
)
from pyvelo.config.bindings.edge_lan_put import LanEdit, LanStep, put_lan
from pyvelo.config.bindings.firewall_get import FIREWALL
from pyvelo.config.bindings.firewall_put import put_firewall
from pyvelo.config.bindings.interfaces_get import INTERFACES
from pyvelo.config.bindings.interfaces_put import put_models
from pyvelo.config.bindings.resources_get import (
    ADDRESS_GROUP_DOMAINS,
    ADDRESS_GROUP_PREFIXES,
)
from pyvelo.config.bindings.service_group_wire import (
    SERVICE_GROUP_BINDINGS,
    field_put,
    with_icmp_types,
    with_ports,
)
from pyvelo.config.bindings.vlans_get import VLANS
from pyvelo.config.bindings.vlans_put import put_vlans
from pyvelo.config.bindings.vpn_get import VPN
from pyvelo.config.bindings.vpn_put import put_vpn
from pyvelo.config.bindings.wan_links_get import WAN_LINKS
from pyvelo.config.bindings.wan_links_put import put_wan_links
from pyvelo.config.model.service_group import ICMP_FIELDS, PORT_FIELDS
from pyvelo.config.snapshot import EdgeWire, ProfileWire
from pyvelo.core.json import Json


@dataclass(frozen=True)
class Put[W, T]:
    """Writes one field's value back into the slice *binding* reads."""

    binding: FieldReader[W, T]
    put: Callable[[W, T, Desired], W]


@dataclass(frozen=True)
class SegmentPut[W, T]:
    """Writes one field of each segment named back into the slice *binding* reads."""

    binding: KeyedBinding[W, T]
    put: Callable[[W, Mapping[str, T], Desired], W]


@dataclass(frozen=True)
class LanPut[W: EdgeWire, T]:
    """Writes one field of an edge's LAN as a step of one LAN edit."""

    binding: EdgeReadingField[T]
    apply: Callable[[LanEdit, T], None]

    def step(self, value: T) -> LanStep:
        """The step that writes *value* into a LAN edit."""
        return lambda edit: self.apply(edit, value)

    def put(self, wire: W, value: T, ctx: Desired) -> W:
        """*wire* with this field alone written."""
        return put_lan(
            wire, EdgeLan(wire, ctx.names), (self.step(value),), ctx.released
        )


type ResourcePut[W] = Put[W, Any] | LanPut[Any, Any]


def checked_puts[P: ResourcePut[Any] | SegmentPut[Any, Any]](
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
EDGE_VLANS_PUT: Final = LanPut(EDGE_VLANS, LanEdit.addresses)
EDGE_INTERFACES_PUT: Final = LanPut(EDGE_INTERFACES, LanEdit.interfaces)
LOCAL_VLANS_PUT: Final = LanPut(LOCAL_VLANS, LanEdit.local)
EDGE_OVERRIDES_PUT: Final = LanPut(EDGE_OVERRIDES, LanEdit.overrides)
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
EDGE_PUTS: Final[tuple[ResourcePut[EdgeWire], ...]] = checked_puts(
    (
        EDGE_VLANS_PUT,
        EDGE_INTERFACES_PUT,
        LOCAL_VLANS_PUT,
        EDGE_OVERRIDES_PUT,
        WAN_LINKS_PUT,
    ),
    EDGE,
)
EDGE_SEGMENT_PUTS: Final[tuple[SegmentPut[EdgeWire, Any], ...]] = checked_puts(
    (BGP_PUT,), EDGE_SEGMENT
)
ADDRESS_GROUP_PUTS: Final[tuple[Put[dict[str, Json], Any], ...]] = checked_puts(
    (ADDRESS_GROUP_PREFIXES_PUT, ADDRESS_GROUP_DOMAINS_PUT), ADDRESS_GROUP
)
SERVICE_GROUP_PUTS: Final[tuple[Put[dict[str, Json], Any], ...]] = checked_puts(
    (
        *(
            Put(SERVICE_GROUP_BINDINGS[f], field_put(with_ports, f))
            for f in PORT_FIELDS
        ),
        *(
            Put(SERVICE_GROUP_BINDINGS[f], field_put(with_icmp_types, f))
            for f in ICMP_FIELDS
        ),
    ),
    SERVICE_GROUP,
)
ALL_PUTS: Final[tuple[ResourcePut[Any] | SegmentPut[Any, Any], ...]] = (
    *PROFILE_PUTS,
    *PROFILE_SEGMENT_PUTS,
    *EDGE_PUTS,
    *EDGE_SEGMENT_PUTS,
    *ADDRESS_GROUP_PUTS,
    *SERVICE_GROUP_PUTS,
)
