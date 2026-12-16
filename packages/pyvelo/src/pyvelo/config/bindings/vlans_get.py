"""Reads of a profile's VLANs from its device settings' LAN networks."""

from dataclasses import dataclass
from datetime import timedelta
from ipaddress import IPv4Address, IPv4Network
from typing import Final, TypedDict

from pyvelo.config.bindings.base import Binding, Names, Read, Unrepresentable
from pyvelo.config.bindings.helpers import (
    built,
    cidr,
    expect,
    module_data,
    read_keyed,
    rows_at,
    segment_ids,
    typed,
)
from pyvelo.config.flatten import render_value
from pyvelo.config.identity import ConfiguredWire
from pyvelo.config.model.profile import DhcpServer, PerEdge, Shared, Vlan, prefix_length
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json, whole

IPV4_BITS: Final = 32
TYPICAL: Final[dict[str, Json]] = {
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


@dataclass(frozen=True)
class DhcpPool:
    """The DHCP pool of a VLAN: its netmask, first host, size and reserved count."""

    netmask: str
    base: int
    count: int
    static_reserved: int


def dhcp_pool(prefix_length: int) -> DhcpPool:
    """The DHCP pool every VLAN of *prefix_length* takes."""
    if not 0 < prefix_length < IPV4_BITS - 1:
        raise ValueError(f"a /{prefix_length} has no DHCP host range")
    hosts = 2 ** (IPV4_BITS - prefix_length) - 2
    base = 1 + min(12, hosts // 2)
    netmask = str(IPv4Network((0, prefix_length)).netmask)
    return DhcpPool(netmask, base, hosts - base + 1, 10)


def _pool(label: str, row: dict[str, Json], length: int) -> Unrepresentable | None:
    try:
        pool = dhcp_pool(length)
    except ValueError as error:
        return Unrepresentable(f"{label}: {error}")
    base, count = row.get("baseDhcpAddr"), row.get("numDhcpAddr")
    if (base, count) != (pool.base, pool.count):
        return Unrepresentable(
            f"{label}: the DHCP pool is base {base}, {count} addresses,"
            f" not the {pool.base}, {pool.count} a /{length} takes"
        )
    return expect(label, row, {"staticReserved": pool.static_reserved})


class _Dhcp(TypedDict):
    enabled: bool
    leaseTimeSeconds: Json
    options: list[Json]
    dhcpRelay: dict[str, Json]


class _Network(TypedDict):
    name: Json
    vlanId: int
    segmentId: int
    bindEdgeAddress: bool
    cidrIp: str | None
    cidrPrefix: int | str | None
    netmask: str | None
    dhcp: _Dhcp


def networks(wire: ConfiguredWire) -> list[dict[str, Json]]:
    """The VLAN rows of a profile or edge."""
    return rows_at(module_data(wire, "deviceSettings"), "lan", "networks")


def vlan_names(wire: ProfileWire) -> dict[int, tuple[str, ...]]:
    """The names of the profile's VLANs by VLAN ID; more than one is a clash."""
    found: dict[int, tuple[str, ...]] = {}
    for row in networks(wire):
        vlan_id, name = row.get("vlanId"), row.get("name")
        if isinstance(vlan_id, int) and isinstance(name, str):
            found[vlan_id] = (*found.get(vlan_id, ()), name)
    return found


def _prefix_length(label: str, netmask: str | None) -> Read[int]:
    try:
        length = IPv4Network((0, str(IPv4Address(str(netmask))))).prefixlen
    except ValueError:
        length = 0
    if length == 0:
        return Unrepresentable(
            f"{label}: netmask is {render_value(netmask)}, not a mask of 1 to 32 bits"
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


def _shared(label: str, row: _Network, ip: str, prefix: int | str) -> Read[Shared]:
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


def _fitted(label: str, raw: dict[str, Json], row: _Network) -> Read[PerEdge | Shared]:
    addressing = _addressing(label, row)
    if isinstance(addressing, Unrepresentable):
        return addressing
    return _pool(label, raw, prefix_length(addressing)) or addressing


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
    label = f"vlan {raw.get('name')!r}"
    row = typed(label, raw, _Network)
    if isinstance(row, Unrepresentable):
        return row
    # The VCO UI shows an absent or null pingResponse as off.
    ping = raw.get("pingResponse")
    ping_response: dict[str, Json] = {"pingResponse": False if ping is None else ping}
    if problem := expect(label, raw | ping_response, TYPICAL, IF_PRESENT):
        return problem
    segment = segments.get(row["segmentId"])
    if segment is None:
        return Unrepresentable(f"{label}: segmentId {row['segmentId']} is no segment")
    addressing = _fitted(label, raw, row)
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


def vlan_id_of(row: dict[str, Json]) -> int | None:
    """The VLAN row's ID, the key VLAN puts match rows by."""
    return whole(row.get("vlanId"))


def _vlans(wire: ProfileWire, names: Names) -> Read[dict[str, Vlan]]:
    """The profile's VLANs by name; one unreadable VLAN holds them all."""
    del names
    segments = segment_ids(wire)
    by_id: dict[int, str] = {}

    def read(raw: dict[str, Json]) -> Read[tuple[str, Vlan]]:
        found = read_vlan(raw, segments)
        if isinstance(found, Unrepresentable):
            return found
        name, vlan = found
        other = by_id.get(vlan.vlan_id)
        if other is not None and name not in by_id.values():
            return Unrepresentable(
                f"vlan {name!r}: VLAN ID {vlan.vlan_id} is also VLAN {other!r}"
            )
        by_id[vlan.vlan_id] = name
        return found

    return read_keyed(networks(wire), read, lambda name: f"vlan {name!r}: named twice")


VLANS: Final = Binding[ProfileWire, dict[str, Vlan]]("vlans", _vlans, "deviceSettings")
