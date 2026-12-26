"""An Edge: profile, model, per-edge addresses, BGP, WAN links and overrides."""

from collections.abc import Mapping
from ipaddress import IPv4Address, IPv4Network
from typing import Annotated, Literal, NamedTuple, Self

from pydantic import AfterValidator, Field, model_validator

from pyvelo.manage.flatten import FieldPath, render_path
from pyvelo.manage.model.common import (
    Asn,
    EdgeName,
    Family,
    FieldProblem,
    Name,
    ObjectName,
    RenamedFrom,
    SegmentName,
    UserModel,
    names_of,
    port_problems,
    refuse,
    repeated,
)
from pyvelo.manage.model.edge_overrides import (
    EdgeInterface,
    EdgeOverrides,
    PortOverride,
    gateway_problems,
    ports_taken_over,
    vlans_taken_over,
)
from pyvelo.manage.model.edge_vlans import EdgeVlan, LocalVlan, VlanOverride
from pyvelo.manage.model.high_availability import NO_PAIR, HighAvailability
from pyvelo.manage.model.wan_link import WanLink, wan_link_problems
from pyvelo.manage.ownership import CreateOnly, KeysOf, OwnedWhenStated, Ref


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


class VlanMap(NamedTuple):
    """One of an Edge's maps of its own VLAN values, and where it lies."""

    path: FieldPath
    vlans: Mapping[str, EdgeVlan]


def _nothing_is_absent(value: EdgeOverrides | None) -> EdgeOverrides | None:
    return None if value == EdgeOverrides() else value


class Edge(UserModel):
    """An Edge and its own settings."""

    kind: Literal["Edge"]
    """Always Edge."""
    version: Literal[1] = 1
    """The file format version; always 1."""
    name: EdgeName
    """The Edge's name."""
    renamed_from: RenamedFrom = None
    profile: Annotated[ObjectName, Ref("Profile")]
    """The profile the Edge uses, by name."""
    model: Annotated[Family, CreateOnly()]
    """The Edge's device family, such as edge6X0; changed only in the VCO, by an RMA."""
    licence: str | None = None
    """The Edge's licence, by name."""
    vlans: Annotated[
        dict[Name, EdgeVlan], KeysOf("profile", ("vlans",), cascade=True)
    ] = Field(default_factory=dict[Name, EdgeVlan])
    """Addresses for the profile's per_edge VLANs, by VLAN name."""
    local_vlans: dict[Name, LocalVlan] = Field(default_factory=dict[Name, LocalVlan])
    """VLANs only this Edge has, by name; absent means none."""
    interfaces: dict[str, EdgeInterface]
    """Every wired and SFP port not in overrides, by port name; GE1: {} for none."""
    segments: dict[SegmentName, EdgeSegment] = Field(
        default_factory=dict[SegmentName, EdgeSegment]
    )
    """The Edge's own settings per segment, by segment name."""
    wan_links: Annotated[dict[Name, WanLink] | None, OwnedWhenStated()] = None
    """User-defined WAN links, by name, owned whole when stated; absent leaves them."""
    high_availability: Annotated[
        HighAvailability | None, OwnedWhenStated(unset=NO_PAIR)
    ] = None
    """A pair of Edges, or none; absent leaves what the VCO has."""
    overrides: Annotated[EdgeOverrides | None, AfterValidator(_nothing_is_absent)] = (
        None
    )
    """What the Edge takes over from its profile; absent takes over nothing."""

    @property
    def port_overrides(self) -> Mapping[str, PortOverride]:
        """The ports the Edge takes over, by port name; empty when none."""
        return ports_taken_over(self.overrides)

    @property
    def vlan_overrides(self) -> Mapping[str, VlanOverride]:
        """The profile VLANs the Edge takes over, by VLAN name; empty when none."""
        return vlans_taken_over(self.overrides)

    @property
    def vlan_maps(self) -> tuple[VlanMap, ...]:
        """The Edge's addresses, overrides and local VLANs, each map with its path."""
        return (
            VlanMap(("vlans",), self.vlans),
            VlanMap(("overrides", "vlans"), self.vlan_overrides),
            VlanMap(("local_vlans",), self.local_vlans),
        )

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
        problems += self._vlan_problems()
        for name, segment in self.segments.items():
            if segment.bgp is not None:
                problems += _filter_problems(("segments", name, "bgp"), segment.bgp)
        if self.wan_links is not None:
            problems += wan_link_problems(("wan_links",), self.wan_links)
        refuse(problems)
        return self

    def _vlan_problems(self) -> list[FieldProblem]:
        problems: list[FieldProblem] = [
            (
                ("overrides", "vlans", name),
                (
                    f"{name} is also in vlans; state it once: in vlans to inherit"
                    " the profile's VLAN or here to take it over"
                ),
            )
            for name in sorted(self.vlans.keys() & self.vlan_overrides.keys())
        ]
        for vlan_id in sorted(repeated(v.vlan_id for v in self.local_vlans.values())):
            users = [n for n, v in self.local_vlans.items() if v.vlan_id == vlan_id]
            problems.append(
                (
                    ("local_vlans",),
                    (
                        f"VLAN ID {vlan_id} is used by {', '.join(users)};"
                        " give each local VLAN its own ID"
                    ),
                )
            )
        return problems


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
