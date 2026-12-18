"""The DHCP of a VLAN row: the pool every VLAN takes and its server, relay or off."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import timedelta
from ipaddress import IPv4Address, IPv4Network
from typing import Final, NotRequired, TypedDict

from pyvelo.config.bindings.base import Read, Unrepresentable
from pyvelo.config.bindings.helpers import built, expect
from pyvelo.config.flatten import render_value
from pyvelo.config.model.vlan import Dhcp, DhcpOff, DhcpRelay, DhcpServer
from pyvelo.core.json import ABSENT, Json

_IPV4_BITS: Final = 32
NO_OPTIONS: Final[Mapping[str, Json]] = {"options": []}
NO_RELAY: Final[Mapping[str, Json]] = {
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
    if not 0 < prefix_length < _IPV4_BITS - 1:
        raise ValueError(f"a /{prefix_length} has no DHCP host range")
    hosts = 2 ** (_IPV4_BITS - prefix_length) - 2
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


class _RelayWire(TypedDict):
    """The `dhcp.dhcpRelay` table of a VLAN row."""

    enabled: NotRequired[bool]
    servers: list[str]
    sourceFromSecondaryIp: NotRequired[bool]


class DhcpWire(TypedDict):
    """The `dhcp` table of a VLAN row."""

    enabled: bool
    leaseTimeSeconds: NotRequired[Json]
    options: NotRequired[Json]
    dhcpRelay: NotRequired[_RelayWire]


def _server(label: str, dhcp: DhcpWire) -> Read[DhcpServer]:
    if problem := expect(f"{label} dhcp", dhcp, NO_OPTIONS):
        return problem
    lease = dhcp.get("leaseTimeSeconds", ABSENT)
    if type(lease) is not int or lease <= 0:
        return Unrepresentable(
            f"{label}: dhcp.leaseTimeSeconds is {render_value(lease)}"
        )
    return built(
        label, lambda: DhcpServer(mode="server", lease=timedelta(seconds=lease))
    )


def _relay(label: str, dhcp: DhcpWire, relay: _RelayWire) -> Read[DhcpRelay]:
    if not dhcp["enabled"] or relay.get("enabled") is False:
        why = (
            "DHCP is off" if not dhcp["enabled"] else "dhcp.dhcpRelay.enabled is false"
        )
        shown = ", ".join(relay["servers"])
        return Unrepresentable(f"{label}: {why} but dhcp.dhcpRelay.servers is {shown}")
    try:
        servers = tuple(IPv4Address(server) for server in relay["servers"])
    except ValueError as error:
        return Unrepresentable(f"{label}: dhcp.dhcpRelay.servers: {error}")
    secondary = relay.get("sourceFromSecondaryIp", False)
    return built(
        label,
        lambda: DhcpRelay(
            mode="relay", servers=servers, source_from_secondary=secondary
        ),
    )


def read_dhcp(label: str, dhcp: DhcpWire) -> Read[Dhcp]:
    """The DHCP a VLAN row's `dhcp` table states, or why not.

    Under relay or off the VCO keeps the lease and options the UI hides; they
    are not read.
    """
    relay = dhcp.get("dhcpRelay", _RelayWire(servers=[]))
    if relay["servers"]:
        return _relay(label, dhcp, relay)
    if problem := expect(f"{label}: dhcp.dhcpRelay", relay, {}, NO_RELAY):
        return problem
    return _server(label, dhcp) if dhcp["enabled"] else DhcpOff(mode="off")
