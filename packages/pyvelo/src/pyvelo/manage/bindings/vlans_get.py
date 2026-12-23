"""Reads of a profile's VLANs from its device settings' LAN networks."""

from collections.abc import Container, Mapping
from ipaddress import IPv4Address, IPv4Network
from typing import Final, NotRequired, TypedDict

from pyvelo.core.json import Json, whole
from pyvelo.manage.bindings.base import Binding, Names, Read, Unrepresentable
from pyvelo.manage.bindings.helpers import (
    built,
    cidr,
    expect,
    module_data,
    read_keyed,
    rows_at,
    segment_ids,
    typed,
)
from pyvelo.manage.bindings.vlan_dhcp_get import DhcpWire, pool_problem, read_dhcp
from pyvelo.manage.flatten import render_value
from pyvelo.manage.identity import ConfiguredWire
from pyvelo.manage.model.vlan import PerEdge, Shared, Vlan, prefix_length
from pyvelo.manage.snapshot import ProfileWire
from pyvelo.wire.routed_rows import MULTICAST_OFF, RADIUS_OFF

TYPICAL: Final[dict[str, Json]] = {
    "cost": 10,
    "disableV4": False,
    "disableV6": True,
    "vnfInsertion": None,
    "radiusAuthentication": RADIUS_OFF,
    "multicast": MULTICAST_OFF,
}
IF_PRESENT: Final[dict[str, Json]] = {
    "disabled": False,
    "ospf": {"enabled": False},
    "override": False,
    "interfaceAddress": None,
    "tagLogicalId": None,
}


class _Network(TypedDict):
    name: Json
    vlanId: int
    segmentId: int
    bindEdgeAddress: bool
    cidrIp: str | None
    cidrPrefix: int | str | None
    netmask: str | None
    dhcp: DhcpWire
    pingResponse: NotRequired[bool | None]
    dnsProxy: bool
    advertise: bool


def networks(wire: ConfiguredWire) -> list[dict[str, Json]]:
    """The VLAN rows of a profile or edge."""
    return rows_at(module_data(wire, "deviceSettings"), "lan", "networks")


def override_networks(wire: ConfiguredWire) -> list[dict[str, Json]]:
    """The edge's VLAN rows with `override` true: its take-overs and local VLANs."""
    return [row for row in networks(wire) if row.get("override") is True]


def is_local(row: Mapping[str, Json], profile_ids: Container[int]) -> bool:
    """Whether edge VLAN row *row* is a local VLAN: an override of no profile VLAN."""
    vlan_id = vlan_id_of(row)
    local = vlan_id is None or vlan_id not in profile_ids
    return row.get("override") is True and local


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
    length = _prefix_length(label, row["netmask"])
    if isinstance(length, Unrepresentable):
        return length
    if row["cidrPrefix"] not in (None, length):
        return Unrepresentable(
            f"{label}: cidrPrefix is {row['cidrPrefix']}, not {length}"
        )
    return built(label, lambda: PerEdge(mode="per_edge", prefix_length=length))


def _shared(label: str, row: _Network, ip: str, prefix: int | str) -> Read[Shared]:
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
    return pool_problem(label, raw, prefix_length(addressing)) or addressing


def _profile_fixed_ips(label: str, raw: dict[str, Json]) -> Unrepresentable | None:
    if (stored := raw.get("fixedIp")) in (None, []):
        return None
    return Unrepresentable(
        f"{label}: fixedIp is {render_value(stored)}; fixed IPs are set per edge"
    )


def read_vlan(
    raw: dict[str, Json], segments: Mapping[int, str]
) -> Read[tuple[str, Vlan]]:
    """One VLAN row's name and VLAN, given segment names by ID, or why not."""
    label = f"vlan {raw.get('name')!r}"
    row = typed(label, raw, _Network)
    if isinstance(row, Unrepresentable):
        return row
    if problem := expect(label, raw, TYPICAL, IF_PRESENT) or _profile_fixed_ips(
        label, raw
    ):
        return problem
    segment = segments.get(row["segmentId"])
    if segment is None:
        return Unrepresentable(f"{label}: segmentId {row['segmentId']} is no segment")
    addressing = _fitted(label, raw, row)
    if isinstance(addressing, Unrepresentable):
        return addressing
    dhcp = read_dhcp(label, row["dhcp"])
    if isinstance(dhcp, Unrepresentable):
        return dhcp
    vlan = built(
        label,
        lambda: Vlan(
            vlan_id=row["vlanId"],
            segment=segment,
            addressing=addressing,
            dhcp=dhcp,
            # The VCO UI shows an absent or null pingResponse as off.
            ping_response=row.get("pingResponse") is True,
            dns_proxy=row["dnsProxy"],
            advertise=row["advertise"],
        ),
    )
    return vlan if isinstance(vlan, Unrepresentable) else (str(raw["name"]), vlan)


def vlan_id_of(row: Mapping[str, Json]) -> int | None:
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
