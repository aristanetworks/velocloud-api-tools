"""An Edge's user-defined WAN links."""

from collections import Counter, defaultdict
from collections.abc import Mapping
from ipaddress import IPv4Address
from typing import Annotated, Final, Literal

from pydantic import Discriminator, Field, StringConstraints, Tag

from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.model.common import (
    VLAN_IDS,
    FieldProblem,
    Name,
    Number,
    RenamedFrom,
    SortedSet,
    UserModel,
    rename_message,
)

type DscpTag = Literal[
    "CS0",
    "CS1",
    "CS2",
    "CS3",
    "CS4",
    "CS5",
    "CS6",
    "CS7",
    "AF11",
    "AF12",
    "AF13",
    "AF21",
    "AF22",
    "AF23",
    "AF31",
    "AF32",
    "AF33",
    "AF41",
    "AF42",
    "AF43",
    "EF",
]
type Mbps = Annotated[Number, Field(gt=0)]
type LinkMode = Literal["active", "backup", "hot_standby"]

_MOST_CLASSES: Final = 8


class StaticSla(UserModel):
    """A static SLA: the latency, jitter and loss the Edge assumes for the path."""

    latency_ms: Annotated[int, Field(ge=0)]
    """Latency in milliseconds."""
    jitter_ms: Annotated[int, Field(ge=0)]
    """Jitter in milliseconds."""
    loss_pct: Annotated[Number, Field(ge=0, le=100)]
    """Packet loss in percent, 0 to 100."""


class ServiceClass(UserModel):
    """One class of service on a private link."""

    dscp: Annotated[SortedSet[DscpTag], Field(min_length=1)]
    """The DSCP tags the class matches, such as [EF]; each tag in one class only."""
    bandwidth_pct: Annotated[int, Field(ge=0, le=100)]
    """The class's share of the link's bandwidth in percent, 0 to 100."""
    default: bool = False
    """true for the class that takes traffic no class matches; exactly one is."""
    policing: bool = False
    """true to police the class to its bandwidth share."""
    static_sla: StaticSla | None = None
    """The class's static SLA; state it on every class or on none."""


class ClassesOfService(UserModel):
    """Classes of service on a private link."""

    strict_ip_precedence: bool = False
    """true to apply strict IP precedence."""
    classes: dict[Name, ServiceClass]
    """One to eight classes, by name."""


class ManualBandwidth(UserModel):
    """Bandwidth set by hand; the Edge does not measure it."""

    up_mbps: Mbps
    """Upstream bandwidth in Mbps."""
    down_mbps: Mbps
    """Downstream bandwidth in Mbps."""


class MeasuredBandwidth(UserModel):
    """Bandwidth the Edge measures."""

    measured: Literal["slow_start", "burst"] = "slow_start"
    """How the Edge measures: slow_start or burst."""


def _bandwidth_kind(value: object) -> Literal["manual", "measured"] | None:
    if isinstance(value, ManualBandwidth):
        return "manual"
    if isinstance(value, MeasuredBandwidth):
        return "measured"
    if not isinstance(value, Mapping):
        return None
    return "measured" if "measured" in value or not value else "manual"


class WanLink(UserModel):
    """A user-defined WAN link on one or more of the Edge's routed WAN ports."""

    renamed_from: RenamedFrom = None
    mode: Literal["public", "private"]
    """public for an internet link, private for a private network such as MPLS."""
    interfaces: Annotated[SortedSet[str], Field(min_length=1)]
    """The routed WAN ports the link runs on, by port name, such as [GE3]."""
    description: Annotated[str, StringConstraints(max_length=256)] = ""
    """Free text, up to 256 characters."""
    access: Literal["wired", "wireless"] = "wired"
    """wired or wireless access."""
    source: IPv4Address | None = None
    """The link's source address; stated with next_hop."""
    next_hop: IPv4Address | None = None
    """The link's next-hop address; stated with source."""
    vlan: Annotated[int, Field(ge=2, le=VLAN_IDS[-1])] | None = None
    """A VLAN ID, 2 to 4094, that tags the link's traffic; absent for none."""
    bandwidth: Annotated[
        Annotated[ManualBandwidth, Tag("manual")]
        | Annotated[MeasuredBandwidth, Tag("measured")],
        Discriminator(_bandwidth_kind),
    ] = MeasuredBandwidth()
    """up_mbps and down_mbps set by hand, or measured: slow_start or burst."""
    link_mode: LinkMode = "active"
    """active, backup, or hot_standby."""
    min_active_links: Literal[1, 2, 3] = 1
    """For a backup or hot_standby link, the active links below which it is used."""
    sdwan_reachable: bool = False
    """On a private link, true when the link reaches the SD-WAN service."""
    backup_reachable: bool = True
    """With sdwan_reachable, whether the SD-WAN service is reachable as a backup."""
    static_sla: StaticSla | None = None
    """A private link's static SLA; with classes_of_service, state it per class."""
    classes_of_service: ClassesOfService | None = None
    """A private link's classes of service; absent for none."""
    mtu: Annotated[int, Field(ge=1)] = 1500
    """The link's MTU; path MTU discovery may later change what the Edge uses."""
    path_mtu_discovery: bool = True
    """Whether path MTU discovery is on."""
    overhead_bytes: Annotated[int, Field(ge=0, le=128)] = 0
    """Bytes of overhead per packet to allow for, 0 to 128."""
    dynamic_bandwidth: bool = False
    """Whether dynamic bandwidth adjustment is on."""
    udp_hole_punching: bool = False
    """Whether UDP hole punching is on."""


def linked_ports(links: Mapping[str, WanLink]) -> frozenset[str]:
    """The ports *links* name."""
    return frozenset(port for link in links.values() for port in link.interfaces)


def wan_link_problems(
    path: FieldPath, links: Mapping[str, WanLink]
) -> list[FieldProblem]:
    """What is wrong with an Edge's *links*, each on its own and taken together."""
    problems: list[FieldProblem] = []
    for name, link in links.items():
        problems += _link_problems((*path, name), link)
    return problems + _shared_port_problems(path, links) + _rename_problems(path, links)


def _link_problems(path: FieldPath, link: WanLink) -> list[FieldProblem]:
    problems: list[FieldProblem] = []
    if (link.source is None) != (link.next_hop is None):
        problems.append((path, "state source and next_hop together, or neither"))
    elif link.source is not None and link.source == link.next_hop:
        problems.append(((*path, "next_hop"), "next_hop must differ from source"))
    if link.link_mode == "active" and link.min_active_links != 1:
        problems.append(
            (
                (*path, "min_active_links"),
                "only a backup or hot_standby link has min_active_links; drop it",
            )
        )
    if not link.sdwan_reachable and not link.backup_reachable:
        problems.append(
            (
                (*path, "backup_reachable"),
                "backup_reachable applies only with sdwan_reachable; drop it",
            )
        )
    if link.mode == "public":
        problems += [
            ((*path, field), f"only a private link has {field}; drop it")
            for field, stated in (
                ("sdwan_reachable", link.sdwan_reachable),
                ("static_sla", link.static_sla is not None),
                ("classes_of_service", link.classes_of_service is not None),
            )
            if stated
        ]
    if link.classes_of_service is not None:
        problems += _class_problems(path, link.classes_of_service, link.static_sla)
    return problems


def _class_problems(
    path: FieldPath, cos: ClassesOfService, link_sla: StaticSla | None
) -> list[FieldProblem]:
    at = (*path, "classes_of_service", "classes")
    classes = cos.classes
    problems: list[FieldProblem] = []
    if not 1 <= len(classes) <= _MOST_CLASSES:
        problems.append((at, f"state 1 to {_MOST_CLASSES} classes, not {len(classes)}"))
    defaults = sum(c.default for c in classes.values())
    if classes and defaults != 1:
        problems.append((at, f"exactly one class is the default; found {defaults}"))
    tags = Counter(t for c in classes.values() for t in c.dscp)
    problems += [
        (at, f"DSCP tag {tag} is in more than one class; keep it in one")
        for tag, count in sorted(tags.items())
        if count > 1
    ]
    with_sla = {c.static_sla is not None for c in classes.values()}
    if len(with_sla) > 1:
        problems.append((at, "state static_sla on every class or on none"))
    if link_sla is not None:
        problems.append(
            (
                (*path, "static_sla"),
                "with classes_of_service, state static_sla on each class instead",
            )
        )
    return problems


def _shared_port_problems(
    path: FieldPath, links: Mapping[str, WanLink]
) -> list[FieldProblem]:
    unaddressed = Counter(
        (port, link.vlan)
        for link in links.values()
        if link.source is None
        for port in link.interfaces
    )
    return [
        (
            path,
            (
                f"{port}{'' if vlan is None else f' VLAN {vlan}'} carries more than"
                " one link without source and next_hop; give each one its own"
            ),
        )
        for (port, vlan), count in unaddressed.items()
        if count > 1
    ]


def _rename_problems(
    path: FieldPath, links: Mapping[str, WanLink]
) -> list[FieldProblem]:
    renames = {n: link.renamed_from for n, link in links.items() if link.renamed_from}
    renamed_to: defaultdict[str, list[str]] = defaultdict(list)
    for name, old in renames.items():
        renamed_to[old].append(name)
    problems: list[FieldProblem] = []
    for name, old in renames.items():
        message = rename_message(
            name,
            old,
            stated_in="wan_links" if old in links else None,
            renamed_to=renamed_to[old],
        )
        if message is not None:
            problems.append(((*path, name, "renamed_from"), message))
    return problems
