"""An Edge: profile, model, per-edge addresses, BGP, WAN links and overrides."""

from collections.abc import Collection, Iterable, Iterator, Mapping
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
    lag_ports,
    names_of,
    port_problems,
    refuse,
    repeated,
)
from pyvelo.manage.model.edge_overrides import (
    LAGS,
    LOCAL_VLANS,
    OWN_PORTS,
    PORT_OVERRIDES,
    VLAN_ADDRESSES,
    VLAN_OVERRIDES,
    EdgeInterface,
    EdgeOverrides,
    Lag,
    PortOverride,
    gateway_problems,
    members_at,
    members_of,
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


class PortMap(NamedTuple):
    """One of an Edge's maps of the ports it takes over, and where it lies."""

    path: FieldPath
    ports: Mapping[str, PortOverride | Lag]


class _Place(NamedTuple):
    """A place that states ports or VLANs whole, and when one belongs there."""

    path: FieldPath
    names: Collection[str]
    advice: str = ""
    """Where to state one that an earlier place states too."""


def _placed_twice(places: Iterable[_Place]) -> Iterator[FieldProblem]:
    first: dict[str, FieldPath] = {}
    for place in places:
        for name in sorted(place.names):
            other = first.setdefault(name, place.path)
            if other != place.path:
                yield (
                    (*place.path, name),
                    (
                        f"{name} is also in {render_path(other)}; state it once:"
                        f" {place.advice}"
                    ),
                )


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
    """The Edge's licence, by name; a new Edge without one gets the target's, if any."""
    vlans: Annotated[
        dict[Name, EdgeVlan], KeysOf("profile", ("vlans",), cascade=True)
    ] = Field(default_factory=dict[Name, EdgeVlan])
    """Addresses for the profile's per_edge VLANs, by VLAN name."""
    local_vlans: dict[Name, LocalVlan] = Field(default_factory=dict[Name, LocalVlan])
    """VLANs only this Edge has, by name; absent means none."""
    interfaces: dict[str, EdgeInterface]
    """Every wired and SFP port not stated elsewhere, by port name; GE1: {} for none."""
    lags: dict[str, Lag] = Field(default_factory=dict[str, Lag])
    """LAGs the Edge takes over, by name; one left out is as its profile has it."""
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
    def port_maps(self) -> tuple[PortMap, ...]:
        """The ports the Edge takes over, LAGs among them, each map with its path."""
        return (
            PortMap(PORT_OVERRIDES, self.port_overrides),
            PortMap(LAGS, self.lags),
        )

    @property
    def lag_of(self) -> Mapping[str, str]:
        """The LAG that each member joins, by the member's name."""
        return {
            port: name for name, lag in self.lags.items() for port in members_of(lag)
        }

    @property
    def vlan_overrides(self) -> Mapping[str, VlanOverride]:
        """The profile VLANs the Edge takes over, by VLAN name; empty when none."""
        return vlans_taken_over(self.overrides)

    @property
    def vlan_maps(self) -> tuple[VlanMap, ...]:
        """The Edge's addresses, overrides and local VLANs, each map with its path."""
        return (
            VlanMap(VLAN_ADDRESSES, self.vlans),
            VlanMap(VLAN_OVERRIDES, self.vlan_overrides),
            VlanMap(LOCAL_VLANS, self.local_vlans),
        )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        places = self._port_places()
        ports = [port for place in places for port in place.names]
        problems = port_problems(OWN_PORTS, self.model, ports)
        problems += _placed_twice(places)
        lags = lag_ports(self.model)
        if unknown := sorted(self.lags.keys() - lags):
            known = names_of(sorted(lags))
            problems.append(
                (LAGS, f"unknown {', '.join(unknown)}; name one of: {known}")
            )
        for port, interface in self.interfaces.items():
            problems += gateway_problems((*OWN_PORTS, port), interface)
        problems += self._vlan_problems()
        for name, segment in self.segments.items():
            if segment.bgp is not None:
                problems += _filter_problems(("segments", name, "bgp"), segment.bgp)
        if self.wan_links is not None:
            problems += wan_link_problems(("wan_links",), self.wan_links)
        refuse(problems)
        return self

    def _port_places(self) -> tuple[_Place, ...]:
        """Each place that states a wired or SFP port."""
        return (
            _Place(OWN_PORTS, self.interfaces),
            _Place(
                PORT_OVERRIDES,
                self.port_overrides,
                "in interfaces to inherit the profile's port or here to take it over",
            ),
            *(
                _Place(
                    members_at(name),
                    members_of(lag),
                    "here to join the LAG or there to be a port of its own",
                )
                for name, lag in self.lags.items()
            ),
        )

    def _vlan_problems(self) -> list[FieldProblem]:
        advice = "in vlans to inherit the profile's VLAN or here to take it over"
        inherited = _Place(VLAN_ADDRESSES, self.vlans)
        taken = _Place(VLAN_OVERRIDES, self.vlan_overrides, advice)
        problems = [*_placed_twice((inherited, taken))]
        for vlan_id in sorted(repeated(v.vlan_id for v in self.local_vlans.values())):
            users = [n for n, v in self.local_vlans.items() if v.vlan_id == vlan_id]
            problems.append(
                (
                    LOCAL_VLANS,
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


def stays_on(profile: str, stored: Edge, held: Collection[FieldPath]) -> bool:
    """Whether edge *stored* is on *profile*; one whose profile is not read counts."""
    return ("profile",) in held or stored.profile == profile
