"""The DHCP of a VLAN row: the pool every VLAN takes and the server settings."""

from dataclasses import dataclass
from datetime import timedelta
from ipaddress import IPv4Network
from typing import Final, TypedDict

from pyvelo.config.bindings.base import Read, Unrepresentable
from pyvelo.config.bindings.helpers import built, expect
from pyvelo.config.model.vlan import DhcpServer
from pyvelo.core.json import Json

IPV4_BITS: Final = 32
TYPICAL_DHCP: Final[dict[str, Json]] = {"enabled": True, "options": []}
TYPICAL_RELAY: Final[dict[str, Json]] = {
    "enabled": False,
    "servers": [],
    "sourceFromSecondaryIp": False,
}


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


def pool_problem(
    label: str, row: dict[str, Json], length: int
) -> Unrepresentable | None:
    """Why the row's DHCP pool is not the one a /length takes, if it is not."""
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


class DhcpWire(TypedDict):
    """The `dhcp` table of a VLAN row."""

    enabled: bool
    leaseTimeSeconds: Json
    options: list[Json]
    dhcpRelay: dict[str, Json]


def dhcp_server(label: str, dhcp: DhcpWire) -> Read[DhcpServer]:
    """The DHCP server a VLAN row's `dhcp` table states, or why not."""
    if problem := expect(f"{label} dhcp", dhcp, TYPICAL_DHCP):
        return problem
    if problem := expect(f"{label} dhcp.dhcpRelay", dhcp["dhcpRelay"], TYPICAL_RELAY):
        return problem
    lease = dhcp["leaseTimeSeconds"]
    if not isinstance(lease, int) or isinstance(lease, bool) or lease <= 0:
        return Unrepresentable(f"{label}: dhcp.leaseTimeSeconds is {lease!r}")
    return built(label, lambda: DhcpServer(lease=timedelta(seconds=lease)))
