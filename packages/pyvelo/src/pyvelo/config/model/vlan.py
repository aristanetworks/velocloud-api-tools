"""The VLANs of a profile and how their Edges are addressed."""

from datetime import timedelta
from ipaddress import IPv4Interface
from typing import Annotated, Literal

from pydantic import Field

from pyvelo.config.model.common import (
    GLOBAL_SEGMENT,
    Duration,
    SegmentName,
    UserModel,
    VlanId,
)

__all__ = ["DhcpServer", "PerEdge", "Shared", "Vlan", "prefix_length"]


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


class DhcpServer(UserModel):
    """The Edge serves DHCP on the VLAN."""

    mode: Literal["server"] = "server"
    """Always server."""
    lease: Duration = Field(
        default=timedelta(hours=24), json_schema_extra={"default": "24h"}
    )
    """How long a lease lasts, such as 24h, 90m or 3600 (seconds)."""


class Vlan(UserModel):
    """A VLAN on the profile's Edges."""

    vlan_id: VlanId
    """The 802.1Q VLAN ID, 1 to 4094; unique within the profile."""
    segment: SegmentName = GLOBAL_SEGMENT
    """The segment the VLAN belongs to, by name."""
    addressing: Annotated[PerEdge | Shared, Field(discriminator="mode")]
    """Where the Edge's address comes from: per_edge or shared."""
    dhcp: DhcpServer = DhcpServer()
    """DHCP on the VLAN."""
    ping_response: bool = True
    """Whether the Edge answers pings on its VLAN address."""
    dns_proxy: bool = True
    """Whether the Edge acts as DNS proxy for the VLAN's clients."""
    advertise: bool = True
    """Whether the Edge advertises the VLAN's network to the overlay."""
