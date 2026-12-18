"""The VLANs of a profile and how their Edges are addressed."""

import re
from datetime import timedelta
from ipaddress import IPv4Address, IPv4Interface
from typing import Annotated, Final, Literal

from pydantic import AfterValidator, Field, TypeAdapter

from pyvelo.config.model.common import (
    GLOBAL_SEGMENT,
    Duration,
    SegmentName,
    UserModel,
    VlanId,
    repeated,
)
from pyvelo.wire.dhcp_options import (
    AddressesType,
    NamesType,
    NumberType,
    TextType,
    dhcp_preset,
)

__all__ = [
    "DHCP_OPTION_ADAPTER",
    "Dhcp",
    "DhcpAddressesOption",
    "DhcpNamesOption",
    "DhcpNumberOption",
    "DhcpOff",
    "DhcpOption",
    "DhcpRelay",
    "DhcpServer",
    "DhcpTextOption",
    "PerEdge",
    "Shared",
    "Vlan",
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


type _DhcpOptionCode = Annotated[int, Field(ge=1, le=254)]

_HEX_OCTETS: Final = re.compile(r"[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2})*")


class DhcpAddressesOption(UserModel):
    """A DHCP option whose value is a list of IPv4 addresses."""

    code: _DhcpOptionCode
    """The DHCP option code, 1 to 254."""
    type: AddressesType
    """Always ipv4."""
    value: Annotated[tuple[IPv4Address, ...], Field(min_length=1)]
    """The addresses, one or more."""


class DhcpNamesOption(UserModel):
    """A DHCP option whose value is a list of domain names."""

    code: _DhcpOptionCode
    """The DHCP option code, 1 to 254."""
    type: NamesType
    """name, or dnssearchname for a domain search list."""
    value: Annotated[tuple[str, ...], Field(min_length=1)]
    """The names, one or more, none empty."""


class DhcpNumberOption(UserModel):
    """A DHCP option whose value is a whole number."""

    code: _DhcpOptionCode
    """The DHCP option code, 1 to 254."""
    type: NumberType
    """int or number."""
    value: int
    """The number, zero or more."""


class DhcpTextOption(UserModel):
    """A DHCP option whose value is text."""

    code: _DhcpOptionCode
    """The DHCP option code, 1 to 254."""
    type: TextType
    """text, or bytes for colon-separated hex such as 0a:0b:0c."""
    value: str
    """The text, not empty, or the bytes as hex octets such as 0a:0b:0c."""


_OptionKinds = DhcpAddressesOption | DhcpNamesOption | DhcpNumberOption | DhcpTextOption


def _value_problem(option: _OptionKinds) -> str | None:
    match option:
        case DhcpAddressesOption():
            return None
        case DhcpNamesOption():
            return "a name is empty" if "" in option.value else None
        case DhcpNumberOption():
            return f"{option.value} is negative" if option.value < 0 else None
        case DhcpTextOption(type="bytes"):
            if _HEX_OCTETS.fullmatch(option.value):
                return None
            return f"{option.value!r} is not hex octets such as 0a:0b:0c"
        case DhcpTextOption():
            return "the text is empty" if not option.value else None


def _checked(option: _OptionKinds) -> _OptionKinds:
    preset = dhcp_preset(option.code)
    if preset is not None and preset.type != option.type:
        raise ValueError(
            f"option {option.code} is the preset {preset.name};"
            f" its type is {preset.type}, not {option.type}"
        )
    if (problem := _value_problem(option)) is not None:
        raise ValueError(f"option {option.code}: {problem}")
    return option


type DhcpOption = Annotated[
    _OptionKinds,
    Field(discriminator="type"),
    AfterValidator(_checked),
]


DHCP_OPTION_ADAPTER: Final = TypeAdapter[DhcpOption](DhcpOption)
"""Builds a DHCP option from its fields."""


def _unique_codes(options: tuple[DhcpOption, ...]) -> tuple[DhcpOption, ...]:
    if codes := repeated(option.code for option in options):
        listed = ", ".join(map(str, codes))
        raise ValueError(
            f"option codes listed more than once: {listed}; list each once"
        )
    return options


class DhcpServer(UserModel):
    """The Edge serves DHCP on the VLAN."""

    mode: Literal["server"]
    """Always server."""
    lease: Duration = Field(
        default=timedelta(hours=24), json_schema_extra={"default": "24h"}
    )
    """How long a lease lasts, such as 24h, 90m or 3600 (seconds)."""
    options: Annotated[tuple[DhcpOption, ...], AfterValidator(_unique_codes)] = ()
    """The DHCP options served, in order; each code once."""


def _servers_once(servers: tuple[IPv4Address, ...]) -> tuple[IPv4Address, ...]:
    if listed := repeated(str(server) for server in servers):
        raise ValueError(f"listed more than once: {', '.join(listed)}; list each once")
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


class Vlan(UserModel):
    """A VLAN on the profile's Edges."""

    vlan_id: VlanId
    """The 802.1Q VLAN ID, 1 to 4094; unique within the profile."""
    segment: SegmentName = GLOBAL_SEGMENT
    """The segment the VLAN belongs to, by name."""
    addressing: Annotated[PerEdge | Shared, Field(discriminator="mode")]
    """Where the Edge's address comes from: per_edge or shared."""
    dhcp: Annotated[Dhcp, Field(discriminator="mode")] = DhcpServer(mode="server")
    """DHCP on the VLAN: server, relay or off."""
    ping_response: bool = True
    """Whether the Edge answers pings on its VLAN address."""
    dns_proxy: bool = True
    """Whether the Edge acts as DNS proxy for the VLAN's clients."""
    advertise: bool = True
    """Whether the Edge advertises the VLAN's network to the overlay."""
