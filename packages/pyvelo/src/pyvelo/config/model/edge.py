"""An Edge: profile, model, per-edge addresses, BGP, WAN links and overrides."""

from collections.abc import Callable, Mapping
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Annotated, Final, Literal, NamedTuple, Self

from pydantic import Field, StringConstraints, field_validator, model_validator

from pyvelo.config.flatten import FieldPath, render_path
from pyvelo.config.model.common import (
    Asn,
    Family,
    FieldProblem,
    Name,
    RenamedFrom,
    SegmentName,
    UserModel,
    names_of,
    port_problems,
    refuse,
    repeated_problem,
)
from pyvelo.config.model.edge_overrides import (
    EdgeInterface,
    EdgeOverrides,
    RoutedOverride,
    gateway_problems,
)
from pyvelo.config.model.wan_link import WanLink, wan_link_problems
from pyvelo.config.ownership import CreateOnly, KeysOf, OwnedWhenStated, Ref
from pyvelo.core.base import MAC_ADDRESS

type _MacAddress = Annotated[str, StringConstraints(pattern=MAC_ADDRESS.pattern)]


class FixedIp(UserModel):
    """A device the Edge's DHCP server always gives the same address."""

    mac: _MacAddress
    """The device's MAC: six colon-separated hex octets, such as 00:00:5e:00:53:01."""
    address: IPv4Address
    """The address the device gets: in the VLAN's network, not the Edge's own."""
    description: str = ""
    """A note on the device."""


class _FixedKey(NamedTuple):
    label: str
    key: Callable[[FixedIp], str]


_FIXED_UNIQUE: Final[tuple[_FixedKey, ...]] = (
    _FixedKey("MACs", lambda fixed: fixed.mac.lower()),
    _FixedKey("addresses", lambda fixed: str(fixed.address)),
)


class EdgeVlan(UserModel):
    """The Edge's own settings for a profile VLAN."""

    address: IPv4Interface
    """The Edge's address and prefix length on the VLAN, such as 10.1.10.1/24."""
    fixed: tuple[FixedIp, ...] = ()
    """Devices given fixed addresses on the VLAN; each MAC and address once."""

    @model_validator(mode="after")
    def _fixed_fit(self) -> Self:
        refuse(_fixed_problems(self))
        return self


def _address_problem(address: IPv4Address, own: IPv4Interface) -> str | None:
    network = own.network
    if address not in network:
        return f"{address} is outside {network}; write an address in the network"
    taken = (
        (own.ip, "the edge's own address on the VLAN"),
        (network.network_address, f"the network address of {network}"),
        (network.broadcast_address, f"the broadcast address of {network}"),
    )
    held = next((what for used, what in taken if used == address), None)
    return None if held is None else f"{address} is {held}; write another address"


def _fixed_problems(vlan: EdgeVlan) -> list[FieldProblem]:
    problems: list[FieldProblem] = [
        (("fixed", str(index)), problem)
        for index, fixed in enumerate(vlan.fixed)
        if (problem := _address_problem(fixed.address, vlan.address)) is not None
    ]
    for label, key in _FIXED_UNIQUE:
        if problem := repeated_problem(
            (key(fixed) for fixed in vlan.fixed), what=label
        ):
            problems.append((("fixed",), problem))
    return problems


class FilterRule(UserModel):
    """One rule of a BGP route filter."""

    prefix: IPv4Network
    """The prefix to match, such as 10.0.0.0/8."""
    exact: bool = False
    """true to match only the prefix itself, false to match longer prefixes too."""
    action: Literal["permit", "deny"]
    """permit or deny matched routes."""


class Neighbor(UserModel):
    """A BGP neighbor."""

    remote_as: Asn
    """The neighbor's AS number."""
    inbound: tuple[Name, ...] = ()
    """Filters applied to routes learned from the neighbor, by name, in order."""
    outbound: tuple[Name, ...] = ()
    """Filters applied to routes sent to the neighbor, by name, in order."""


class Bgp(UserModel):
    """BGP on the Edge."""

    local_as: Asn
    """The Edge's own AS number."""
    neighbors: dict[IPv4Address, Neighbor] = Field(
        default_factory=dict[IPv4Address, Neighbor]
    )
    """BGP neighbors, by address."""
    filters: dict[Name, tuple[FilterRule, ...]] = Field(
        default_factory=dict[Name, tuple[FilterRule, ...]]
    )
    """Route filters, by name; each a list of rules checked in order."""


class EdgeSegment(UserModel):
    """The Edge's own settings for one segment."""

    bgp: Bgp | None = None
    """BGP on the Edge in the segment; absent turns it off."""


class Edge(UserModel):
    """An Edge and its own settings."""

    kind: Literal["Edge"]
    """Always Edge."""
    version: Literal[1] = 1
    """The file format version; always 1."""
    name: Name
    """The Edge's name."""
    renamed_from: RenamedFrom = None
    profile: Annotated[Name, Ref("Profile")]
    """The profile the Edge uses, by name."""
    model: Annotated[Family, CreateOnly()]
    """The Edge's device family, such as edge6X0; changed only in the VCO, by an RMA."""
    licence: str | None = None
    """The Edge's licence, by name."""
    vlans: Annotated[
        dict[Name, EdgeVlan], KeysOf("profile", ("vlans",), cascade=True)
    ] = Field(default_factory=dict[Name, EdgeVlan])
    """Addresses for the profile's per_edge VLANs, by VLAN name."""
    interfaces: dict[str, EdgeInterface]
    """Every wired and SFP port not in overrides, by port name; GE1: {} for none."""
    segments: dict[SegmentName, EdgeSegment] = Field(
        default_factory=dict[SegmentName, EdgeSegment]
    )
    """The Edge's own settings per segment, by segment name."""
    wan_links: Annotated[dict[Name, WanLink] | None, OwnedWhenStated()] = None
    """User-defined WAN links, by name, owned whole when stated; absent leaves them."""
    overrides: EdgeOverrides | None = None
    """What the Edge takes over from its profile; absent takes over nothing."""

    @property
    def port_overrides(self) -> Mapping[str, RoutedOverride]:
        """The ports the Edge takes over, by port name; empty when none."""
        return {} if self.overrides is None else self.overrides.interfaces

    @field_validator("overrides")
    @classmethod
    def _nothing_is_absent(cls, value: EdgeOverrides | None) -> EdgeOverrides | None:
        return None if value == EdgeOverrides() else value

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        overridden = self.port_overrides
        ports = (*self.interfaces, *overridden)
        problems = port_problems(("interfaces",), self.model, ports)
        problems += [
            (
                ("overrides", "interfaces", port),
                (
                    f"{port} is also in interfaces; state it once: in interfaces"
                    " to inherit the profile's port or here to take it over"
                ),
            )
            for port in sorted(self.interfaces.keys() & overridden.keys())
        ]
        for port, interface in self.interfaces.items():
            problems += gateway_problems(("interfaces", port), interface)
        for name, segment in self.segments.items():
            if segment.bgp is not None:
                problems += _filter_problems(("segments", name, "bgp"), segment.bgp)
        if self.wan_links is not None:
            problems += wan_link_problems(("wan_links",), self.wan_links)
        refuse(problems)
        return self


def _filter_problems(path: FieldPath, bgp: Bgp) -> list[FieldProblem]:
    filters = render_path((*path, "filters"))
    problems: list[FieldProblem] = []
    for address, neighbor in bgp.neighbors.items():
        for direction, names in (
            ("inbound", neighbor.inbound),
            ("outbound", neighbor.outbound),
        ):
            unknown = [n for n in names if n not in bgp.filters]
            if unknown:
                problems.append(
                    (
                        (*path, "neighbors", str(address), direction),
                        (
                            f"unknown filter {', '.join(unknown)}; name one of"
                            f" {filters}: {names_of(bgp.filters)}"
                        ),
                    )
                )
    return problems
