"""The VLANs of a profile and how their Edges are addressed."""

from datetime import timedelta
from ipaddress import IPv4Address, IPv4Interface
from typing import Annotated, Final, Literal

from pydantic import AfterValidator, Field

from pyvelo.manage.model.common import (
    GLOBAL_SEGMENT,
    Duration,
    SegmentName,
    UserModel,
    VlanId,
    render_duration,
    repeated_problem,
)
from pyvelo.manage.model.dhcp_option import DhcpOptions

__all__ = [
    "Dhcp",
    "DhcpOff",
    "DhcpRelay",
    "DhcpServer",
    "PerEdge",
    "Shared",
    "Vlan",
    "VlanSettings",
    "prefix_length",
]


class PerEdge(UserModel):
    """Each Edge sets its own address on the VLAN."""

    mode: Literal["per_edge"]
    """Each Edge gives the VLAN its own address."""
    prefix_length: Annotated[int, Field(ge=1, le=32)] = 24
    """The prefix length of every Edge's address on the VLAN."""


class Shared(UserModel):
    """All Edges share one address on the VLAN."""

    mode: Literal["shared"]
    """Every Edge uses the same address."""
    address: IPv4Interface
    """The Edge's address and prefix length on the VLAN, such as 172.16.30.1/24."""


def prefix_length(addressing: PerEdge | Shared) -> int:
    """The prefix length of a VLAN's addressing."""
    if isinstance(addressing, PerEdge):
        return addressing.prefix_length
    return addressing.address.network.prefixlen


_LEASES: Final = tuple(
    timedelta(seconds=seconds) for seconds in (900, 3600, 14400, 43200, 86400, 604800)
)
"""The DHCP leases the VCO accepts on a VLAN; it refuses any other."""


def _accepted_lease(lease: timedelta) -> timedelta:
    if lease not in _LEASES:
        accepted = ", ".join(map(render_duration, _LEASES))
        raise ValueError(
            f"a lease of {render_duration(lease)} is refused by the VCO;"
            f" write one of {accepted}"
        )
    return lease


class DhcpServer(UserModel):
    """The Edge serves DHCP on the VLAN."""

    mode: Literal["server"]
    """Always server."""
    lease: Annotated[Duration, AfterValidator(_accepted_lease)] = Field(
        default=timedelta(hours=24), json_schema_extra={"default": "24h"}
    )
    """How long a lease lasts: one of 15m, 1h, 4h, 12h, 24h or 7d."""
    options: DhcpOptions = ()
    """The DHCP options served, in order; each code once."""


def _servers_once(servers: tuple[IPv4Address, ...]) -> tuple[IPv4Address, ...]:
    if problem := repeated_problem(str(server) for server in servers):
        raise ValueError(problem)
    return servers


class DhcpRelay(UserModel):
    """The Edge relays the VLAN's DHCP requests to other servers."""

    mode: Literal["relay"]
    """Always relay."""
    servers: Annotated[
        tuple[IPv4Address, ...], Field(min_length=1), AfterValidator(_servers_once)
    ]
    """The DHCP servers requests are relayed to, one or more, each once."""
    source_from_secondary: bool = False
    """Whether relayed requests come from the VLAN's secondary address."""


class DhcpOff(UserModel):
    """The Edge gives out no addresses on the VLAN."""

    mode: Literal["off"]
    """Always off."""


Dhcp = DhcpServer | DhcpRelay | DhcpOff


class VlanSettings(UserModel):
    """A VLAN's settings apart from its ID and addressing."""

    segment: SegmentName = GLOBAL_SEGMENT
    """The segment the VLAN belongs to, by name."""
    dhcp: Annotated[Dhcp, Field(discriminator="mode")] = DhcpServer(mode="server")
    """DHCP on the VLAN: server, relay or off."""
    ping_response: bool = True
    """Whether the Edge answers pings on its VLAN address."""
    dns_proxy: bool = True
    """Whether the Edge acts as DNS proxy for the VLAN's clients."""
    advertise: bool
    """Whether the Edge advertises the VLAN's network to the overlay; always stated."""


class Vlan(VlanSettings):
    """A VLAN on the profile's Edges."""

    vlan_id: VlanId
    """The 802.1Q VLAN ID, 1 to 4094; unique within the profile."""
    addressing: Annotated[PerEdge | Shared, Field(discriminator="mode")]
    """Where the Edge's address comes from: per_edge or shared."""
