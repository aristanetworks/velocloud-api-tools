"""The VLANs of a profile and how their Edges are addressed."""

from collections.abc import Iterable, Mapping
from datetime import timedelta
from ipaddress import IPv4Address, IPv4Interface
from typing import Annotated, Final, Literal, NamedTuple, Protocol

from pydantic import AfterValidator, Field

from pyvelo.core.json import Json, dig
from pyvelo.manage.flatten import FieldPath, Leaves, entry_of
from pyvelo.manage.model.common import (
    GLOBAL_SEGMENT,
    Duration,
    FieldProblem,
    Name,
    SegmentName,
    UserModel,
    render_duration,
    repeated_problem,
)
from pyvelo.manage.model.dhcp_option import DhcpOptions

__all__ = [
    "VLANS_FIELD",
    "Dhcp",
    "DhcpOff",
    "DhcpRelay",
    "DhcpServer",
    "NameKey",
    "NamedVlan",
    "PerEdge",
    "Shared",
    "Vlan",
    "VlanName",
    "VlanSettings",
    "dhcp_serves",
    "local_vlan_label",
    "name_key",
    "names_by_id",
    "numbered_vlan",
    "prefix_length",
    "same_name_problems",
    "same_vlan",
    "shared_address_at",
    "vlan_ids_at",
    "vlan_label",
    "vlans_lost",
]


VLANS_FIELD: Final[FieldPath] = ("vlans",)
"""The map of a Profile's VLANs, and of an Edge's addresses for them, by its path."""


def numbered_vlan(vlan_id: int, name: str | None = None) -> str:
    """A VLAN in a list of VLANs: 10 (corp), or 10 with no name."""
    return f"{vlan_id} ({name})" if name else str(vlan_id)


def vlan_label(vlan_id: int, name: str | None = None) -> str:
    """A VLAN as text names it: VLAN 10 (corp), or VLAN 10 with no name."""
    return f"VLAN {numbered_vlan(vlan_id, name)}"


def local_vlan_label(vlan_id: int, name: str | None = None) -> str:
    """An edge's local VLAN as text names it: local VLAN 10 (corp)."""
    return f"local {vlan_label(vlan_id, name)}"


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
    """A VLAN's settings apart from its name and addressing."""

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

    name: Name
    """The VLAN's name; no other VLAN of its segment has it, in any case."""
    addressing: Annotated[PerEdge | Shared, Field(discriminator="mode")]
    """Where the Edge's address comes from: per_edge or shared."""


class NamedVlan(Protocol):
    """A VLAN with a name of its own: a profile's or a local one."""

    @property
    def name(self) -> str:
        """The VLAN's name."""
        ...

    @property
    def segment(self) -> str:
        """The segment the VLAN belongs to, by name."""
        ...


class VlanName(NamedTuple):
    """A VLAN's name and the segment it is named in."""

    name: str
    segment: str


def names_by_id(vlans: Mapping[int, NamedVlan]) -> dict[int, str]:
    """The name of each of *vlans*, by VLAN ID."""
    return {vlan_id: vlan.name for vlan_id, vlan in vlans.items()}


type NameKey = tuple[str, str]


def name_key(vlan: NamedVlan) -> NameKey:
    """What the VCO keeps apart: the segment, and the name without regard to case."""
    return vlan.segment, vlan.name.casefold()


def vlan_names_at(vlans: FieldPath, leaves: Leaves) -> dict[int, VlanName]:
    """The name and segment of each VLAN of the map at *vlans*, by VLAN ID."""
    found: dict[int, VlanName] = {}
    for path, name in leaves.items():
        *at, field = path
        if field == "name" and path[:-2] == vlans and isinstance(name, str):
            segment = leaves.get((*at, "segment"))
            if isinstance(segment, str):
                found[int(at[-1])] = VlanName(name, segment)
    return found


def vlan_ids_at(vlans: FieldPath, paths: Iterable[FieldPath]) -> set[int]:
    """The IDs of the VLANs in the map at *vlans* that *paths* lie in."""
    entries = (entry_of(path, vlans) for path in paths)
    return {int(entry) for entry in entries if entry is not None}


def vlans_lost(before: Leaves, after: Leaves) -> frozenset[int]:
    """The VLANs of a profile that it has *before* a change and not *after*."""
    had, has = (vlan_names_at(VLANS_FIELD, leaves) for leaves in (before, after))
    return frozenset(had.keys() - has.keys())


def shared_address_at(vlan: FieldPath, leaves: Leaves) -> str | None:
    """The address every edge has on the profile VLAN at *vlan*, if it is shared."""
    address = dig(leaves.get((*vlan, "addressing")), "address")
    return address if isinstance(address, str) else None


def dhcp_serves(dhcp: Json) -> bool:
    """Whether *dhcp*, a VLAN's DHCP settings, turns the DHCP server on."""
    return dig(dhcp, "mode") == "server"


def same_vlan(
    vlan_id: int, vlan: NamedVlan, among: Mapping[int, NamedVlan]
) -> int | None:
    """The VLAN of *among* with that VLAN ID or, if there is none, with that name."""
    if vlan_id in among:
        return vlan_id
    key = name_key(vlan)
    return next((n for n, other in among.items() if name_key(other) == key), None)


def same_name_problems(
    at: FieldPath, vlans: Mapping[int, NamedVlan], *, what: str = "VLAN"
) -> list[FieldProblem]:
    """A problem for each of *vlans*, a map at *at*, named as an earlier one is."""
    first: dict[NameKey, int] = {}
    problems: list[FieldProblem] = []
    for vlan_id, vlan in sorted(vlans.items()):
        other = first.setdefault(name_key(vlan), vlan_id)
        if other != vlan_id:
            problems.append(
                (
                    (*at, str(vlan_id), "name"),
                    (
                        f"{what} {other} and {what} {vlan_id} are both named"
                        f" {vlans[other].name} in {vlan.segment};"
                        " give each its own name"
                    ),
                )
            )
    return problems
