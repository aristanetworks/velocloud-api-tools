"""Reads of a profile's VLANs from its device settings' LAN networks."""

import json
from dataclasses import dataclass
from datetime import timedelta
from ipaddress import IPv4Address, IPv4Network
from typing import Final, TypedDict, override

from pyvelo.config.bindings.base import Names, ProfileBinding, Read, Unrepresentable
from pyvelo.config.bindings.helpers import (
    built,
    cidr,
    expect,
    lacks,
    module_data,
    segment_ids,
    typed,
)
from pyvelo.config.model.profile import DhcpServer, PerEdge, Shared, Vlan
from pyvelo.config.snapshot import EdgeWire, ProfileWire
from pyvelo.core.json import Json, is_dict, is_list

TYPICAL: Final[dict[str, Json]] = {
    "baseDhcpAddr": 13,
    "numDhcpAddr": 242,
    "staticReserved": 10,
    "cost": 10,
    "disableV4": False,
    "disableV6": True,
    "dnsProxy": True,
    "pingResponse": True,
    "vnfInsertion": None,
    "radiusAuthentication": {"aclCheck": False, "enabled": False, "macBypass": []},
    "multicast": {
        "igmp": {"enabled": False, "type": "IGMP_V2"},
        "igmpHostQueryIntervalSeconds": None,
        "igmpMaxQueryResponse": None,
        "pim": {"enabled": False, "type": "PIM_SM"},
        "pimHelloTimerSeconds": None,
        "pimKeepAliveTimerSeconds": None,
        "pimPruneIntervalSeconds": None,
    },
}
IF_PRESENT: Final[dict[str, Json]] = {
    "disabled": False,
    "fixedIp": [],
    "ospf": {"enabled": False},
    "override": False,
    "interfaceAddress": None,
    "tagLogicalId": None,
}
TYPICAL_DHCP: Final[dict[str, Json]] = {"enabled": True, "options": []}
TYPICAL_RELAY: Final[dict[str, Json]] = {
    "enabled": False,
    "servers": [],
    "sourceFromSecondaryIp": False,
}
TYPICAL_PER_EDGE: Final[dict[str, Json]] = {"advertise": True}
TYPICAL_SHARED: Final[dict[str, Json]] = {"advertise": False}


class _Dhcp(TypedDict):
    enabled: bool
    leaseTimeSeconds: Json
    options: list[Json]
    dhcpRelay: dict[str, Json]


class _Network(TypedDict):
    name: str
    vlanId: int
    segmentId: int
    bindEdgeAddress: bool
    cidrIp: str | None
    cidrPrefix: int | None
    netmask: str | None
    dhcp: _Dhcp


def networks(wire: ProfileWire | EdgeWire) -> list[dict[str, Json]]:
    """The VLAN rows of a profile or edge."""
    lan = module_data(wire, "deviceSettings").get("lan")
    rows = lan.get("networks") if is_dict(lan) else None
    return [row for row in rows if is_dict(row)] if is_list(rows) else []


def vlan_names(wire: ProfileWire) -> dict[int, str]:
    """The profile's VLAN names by VLAN ID; an ID two rows carry names none."""
    found: dict[int, str] = {}
    repeated: set[int] = set()
    for row in networks(wire):
        vlan_id, name = row.get("vlanId"), row.get("name")
        if isinstance(vlan_id, int) and isinstance(name, str):
            if vlan_id in found:
                repeated.add(vlan_id)
            found[vlan_id] = name
    return {vlan_id: name for vlan_id, name in found.items() if vlan_id not in repeated}


def _prefix_length(label: str, netmask: str | None) -> Read[int]:
    try:
        length = IPv4Network((0, str(IPv4Address(str(netmask))))).prefixlen
    except ValueError:
        length = 0
    if length == 0:
        return Unrepresentable(
            f"{label}: netmask is {json.dumps(netmask)}, not a mask of 1 to 32 bits"
        )
    return length


def _per_edge(label: str, row: _Network) -> Read[PerEdge]:
    if problem := expect(label, row, TYPICAL_PER_EDGE):
        return problem
    length = _prefix_length(label, row["netmask"])
    if isinstance(length, Unrepresentable):
        return length
    if row["cidrPrefix"] not in (None, length):
        return Unrepresentable(
            f"{label}: cidrPrefix is {row['cidrPrefix']}, not {length}"
        )
    return built(label, lambda: PerEdge(mode="per_edge", prefix_length=length))


def _shared(label: str, row: _Network, ip: str, prefix: int) -> Read[Shared]:
    if problem := expect(label, row, TYPICAL_SHARED):
        return problem
    try:
        address = cidr(ip, prefix)
    except ValueError:
        return Unrepresentable(f"{label}: {ip}/{prefix} is not an IPv4 address")
    if row["netmask"] != str(address.netmask):
        return Unrepresentable(
            f"{label}: netmask is {row['netmask']}, not {address.netmask}"
        )
    return built(label, lambda: Shared(mode="shared", address=address))


def _addressing(label: str, row: _Network) -> Read[PerEdge | Shared]:
    ip, prefix, bound = row["cidrIp"], row["cidrPrefix"], row["bindEdgeAddress"]
    if bound is False and ip is None:
        return _per_edge(label, row)
    if bound is True and ip is not None and prefix is not None:
        return _shared(label, row, ip, prefix)
    return Unrepresentable(
        f"{label}: bindEdgeAddress {bound} with cidrIp {ip} and cidrPrefix {prefix}"
        " is neither a per-edge nor a shared address"
    )


def _dhcp(label: str, row: _Network) -> Read[DhcpServer]:
    dhcp = row["dhcp"]
    if problem := expect(f"{label} dhcp", dhcp, TYPICAL_DHCP):
        return problem
    if problem := expect(f"{label} dhcp.dhcpRelay", dhcp["dhcpRelay"], TYPICAL_RELAY):
        return problem
    lease = dhcp["leaseTimeSeconds"]
    if not isinstance(lease, int) or isinstance(lease, bool) or lease <= 0:
        return Unrepresentable(f"{label}: dhcp.leaseTimeSeconds is {lease!r}")
    return built(label, lambda: DhcpServer(lease=timedelta(seconds=lease)))


def read_vlan(raw: dict[str, Json], segments: dict[int, str]) -> Read[tuple[str, Vlan]]:
    """One VLAN row's name and VLAN, given segment names by ID, or why not."""
    row = typed(raw, _Network)
    label = f"vlan {raw.get('name')!r}"
    if problem := lacks(label, raw, _Network.__required_keys__):
        return problem
    if problem := expect(label, raw, TYPICAL, IF_PRESENT):
        return problem
    segment = segments.get(row["segmentId"])
    if segment is None:
        return Unrepresentable(f"{label}: segmentId {row['segmentId']} is no segment")
    addressing = _addressing(label, row)
    if isinstance(addressing, Unrepresentable):
        return addressing
    dhcp = _dhcp(label, row)
    if isinstance(dhcp, Unrepresentable):
        return dhcp
    vlan = built(
        label,
        lambda: Vlan(
            vlan_id=row["vlanId"], segment=segment, addressing=addressing, dhcp=dhcp
        ),
    )
    return vlan if isinstance(vlan, Unrepresentable) else (str(raw["name"]), vlan)


@dataclass
class Vlans(ProfileBinding[dict[str, Vlan]]):
    """Reads the profile's VLANs; one unreadable VLAN holds them all."""

    field: str = "vlans"

    @override
    def get(self, wire: ProfileWire, names: Names) -> Read[dict[str, Vlan]]:
        """The profile's VLANs by name, or why they cannot be read."""
        segments = segment_ids(wire)
        found: dict[str, Vlan] = {}
        by_id: dict[int, str] = {}
        for raw in networks(wire):
            read = read_vlan(raw, segments)
            if isinstance(read, Unrepresentable):
                return read
            name, vlan = read
            if name in found:
                return Unrepresentable(f"vlan {name!r}: named twice")
            if (other := by_id.get(vlan.vlan_id)) is not None:
                return Unrepresentable(
                    f"vlan {name!r}: VLAN ID {vlan.vlan_id} is also VLAN {other!r}"
                )
            found[name] = vlan
            by_id[vlan.vlan_id] = name
        return found


VLANS: Final = Vlans()
