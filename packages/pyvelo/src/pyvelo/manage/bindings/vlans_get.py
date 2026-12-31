"""Reads of a profile's VLANs from its device settings' LAN networks."""

from collections.abc import Container, Mapping
from ipaddress import IPv4Address, IPv4Network
from typing import Final, TypedDict

from pyvelo.core.json import Json, whole
from pyvelo.manage.bindings.base import Binding, Names, Read, Unrepresentable
from pyvelo.manage.bindings.helpers import (
    built,
    cidr,
    module_data,
    rows_at,
    segment_ids,
    typed,
    unread_key,
)
from pyvelo.manage.bindings.vlan_dhcp_get import DhcpWire, pool_problem, read_dhcp
from pyvelo.manage.flatten import render_value
from pyvelo.manage.identity import ConfiguredWire
from pyvelo.manage.model.common import VLAN_IDS
from pyvelo.manage.model.vlan import (
    NamedVlan,
    PerEdge,
    Shared,
    Vlan,
    prefix_length,
    same_name_problems,
    vlan_label,
)
from pyvelo.manage.snapshot import ProfileWire
from pyvelo.wire.row_tables import VLAN_ROW, meanings


class _Network(TypedDict):
    name: Json
    vlanId: int
    segmentId: int
    bindEdgeAddress: bool
    cidrIp: str | None
    cidrPrefix: int | str | None
    netmask: str | None
    dhcp: DhcpWire
    pingResponse: bool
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


def row_name(row: Mapping[str, Json]) -> str | None:
    """The name a VLAN row stores; None when it stores no name."""
    name = row.get("name")
    return name if isinstance(name, str) and name else None


def row_label(row: Mapping[str, Json]) -> str:
    """The VLAN row as a message names it, by its ID if it has one."""
    vlan_id, name = vlan_id_of(row), row_name(row)
    if vlan_id is not None:
        return vlan_label(vlan_id, name)
    return f"the VLAN named {name!r}" if name else "a VLAN row"


def vlan_names(wire: ProfileWire) -> dict[int, str]:
    """The name of each VLAN the profile stores, by VLAN ID."""
    return {
        vlan_id: name
        for row in networks(wire)
        if (vlan_id := vlan_id_of(row)) is not None
        and isinstance(name := row.get("name"), str)
    }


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


def _profile_fixed_ips(label: str, meant: dict[str, Json]) -> Unrepresentable | None:
    if (stored := meant["fixedIp"]) == []:
        return None
    return Unrepresentable(
        f"{label}: fixedIp is {render_value(stored)}; fixed IPs are set per edge"
    )


def _no_vlan_id(label: str, row: _Network) -> Unrepresentable | None:
    if row["vlanId"] in VLAN_IDS:
        return None
    return Unrepresentable(f"{label}: vlanId {row['vlanId']} is no VLAN ID")


def read_vlan(
    raw: dict[str, Json], segments: Mapping[int, str]
) -> Read[tuple[int, Vlan]]:
    """One VLAN row's VLAN ID and VLAN, given segment names by ID, or why not."""
    label = row_label(raw)
    meant = meanings(raw, VLAN_ROW)
    row = typed(label, meant, _Network)
    if isinstance(row, Unrepresentable):
        return row
    if problem := (
        unread_key(label, meant, VLAN_ROW)
        or _profile_fixed_ips(label, meant)
        or _no_vlan_id(label, row)
    ):
        return problem
    segment = segments.get(row["segmentId"])
    if segment is None:
        return Unrepresentable(f"{label}: segmentId {row['segmentId']} is no segment")
    addressing = _fitted(label, meant, row)
    if isinstance(addressing, Unrepresentable):
        return addressing
    dhcp = read_dhcp(label, row["dhcp"])
    if isinstance(dhcp, Unrepresentable):
        return dhcp
    vlan = built(
        label,
        lambda: Vlan(
            name=str(row["name"]),
            segment=segment,
            addressing=addressing,
            dhcp=dhcp,
            ping_response=row["pingResponse"],
            dns_proxy=row["dnsProxy"],
            advertise=row["advertise"],
        ),
    )
    return vlan if isinstance(vlan, Unrepresentable) else (row["vlanId"], vlan)


def vlan_id_of(row: Mapping[str, Json]) -> int | None:
    """The VLAN row's ID, the key VLAN puts match rows by."""
    return whole(row.get("vlanId"))


def listed_twice(label: str, *names: str) -> Unrepresentable:
    """Why VLANs cannot be read when two rows, of *names* if said, have one VLAN ID."""
    said = f": as {' and as '.join(names)}" if names else ""
    return Unrepresentable(f"{label} is listed twice{said}")


def _vlans(wire: ProfileWire, names: Names) -> Read[dict[int, Vlan]]:
    """The profile's VLANs by VLAN ID; one unreadable VLAN holds them all."""
    del names
    segments = segment_ids(wire)
    found: dict[int, Vlan] = {}
    for raw in networks(wire):
        read = read_vlan(raw, segments)
        if isinstance(read, Unrepresentable):
            return read
        vlan_id, vlan = read
        if (first := found.get(vlan_id)) is not None:
            return listed_twice(vlan_label(vlan_id), first.name, vlan.name)
        found[vlan_id] = vlan
    return same_names(found) or found


def same_names(
    vlans: Mapping[int, NamedVlan], *, what: str = "VLAN"
) -> Unrepresentable | None:
    """Why *vlans* cannot be read when a segment has two of one name, or None."""
    problems = same_name_problems((), vlans, what=what)
    return Unrepresentable(problems[0][1]) if problems else None


VLANS: Final = Binding[ProfileWire, dict[int, Vlan]]("vlans", _vlans, "deviceSettings")
