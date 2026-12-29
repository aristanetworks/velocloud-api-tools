"""Reads of an edge's user-defined WAN links from its WAN module."""

import re
from collections.abc import Iterable, Mapping
from typing import Final, Literal, NamedTuple, NotRequired, TypedDict, get_args

from pydantic import TypeAdapter

from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import (
    FieldRead,
    Read,
    Unrepresentable,
    by_key,
)
from pyvelo.manage.bindings.edge_lan import EdgeLan, EdgeReadingField
from pyvelo.manage.bindings.helpers import (
    as_list,
    built,
    expect,
    module_data,
    named_row,
    read_keyed,
    rows_at,
    typed,
)
from pyvelo.manage.bindings.interfaces_put import ROUTED
from pyvelo.manage.flatten import render_path, render_value
from pyvelo.manage.model.common import Name, UserModel
from pyvelo.manage.model.edge_overrides import effective_routed
from pyvelo.manage.model.wan_link import (
    ClassesOfService,
    LinkMode,
    ManualBandwidth,
    MeasuredBandwidth,
    ServiceClass,
    StaticSla,
    WanLink,
    wan_link_problems,
)
from pyvelo.manage.snapshot import MODULE_NAMES, EdgeWire
from pyvelo.wire.routed_rows import PORT_OVERLAYS, PortRole

type LinkDiscovery = Literal["AUTO_DISCOVERED", "USER_DEFINED"]


class _Class(TypedDict):
    name: str
    dscpTags: list[str]
    bandwidthPct: int
    defaultClassOfService: bool
    policing: NotRequired[bool]
    staticSLA: NotRequired[dict[str, Json]]


class _Link(TypedDict):
    name: str
    mode: Literal["PUBLIC", "PRIVATE"]
    type: Literal["WIRED", "WIRELESS"]
    interfaces: list[str]
    description: NotRequired[str | None]
    sourceIpAddress: NotRequired[str | None]
    nextHopIpAddress: NotRequired[str | None]
    customVlanId: bool
    vlanId: int
    bwMeasurement: Literal["SLOW_START", "STATIC", "USER_DEFINED"]
    backupOnly: bool
    hotStandby: NotRequired[bool]
    minActiveLinks: NotRequired[int]
    orchestratorServiceReachable: NotRequired[bool]
    orchestratorServiceReachableBackup: NotRequired[bool]
    staticSlaEnabled: bool
    staticSLA: dict[str, Json]
    classesofServiceEnabled: NotRequired[bool]
    strictIpPrecedence: NotRequired[bool]
    MTU: int
    pmtudDisabled: NotRequired[bool]
    overheadBytes: int
    dynamicBwAdjustmentEnabled: bool
    udpHolePunching: bool


_STATED_ONLY_AS: Final[Mapping[str, Json]] = {
    "addressingVersion": "IPv4",
    "privateNetwork": None,
    "dscpTag": "",
    "enable8021P": False,
    "encryptOverlay": True,
    "wirelessAccessType": "TERRESTRIAL",
    "severelyRateLimited": False,
    "enhancedDBA": False,
}
SLA_FIELDS: Final[Mapping[str, str]] = {
    "latencyMs": "latency_ms",
    "jitterMs": "jitter_ms",
    "lossPct": "loss_pct",
}
BANDWIDTH_FIELDS: Final[Mapping[str, str]] = {
    "upstreamMbps": "up_mbps",
    "downstreamMbps": "down_mbps",
}
_NUMBER: Final = re.compile(r"\d+(\.\d+)?")
_NAME: Final = TypeAdapter[str](Name)


def _from_numbers[M: UserModel](
    label: str, wire: Mapping[str, Json], fields: Mapping[str, str], kind: type[M]
) -> Read[M]:
    found: dict[str, int | float] = {}
    for key, field in fields.items():
        value = wire.get(key)
        if isinstance(value, str) and _NUMBER.fullmatch(value):
            value = float(value) if "." in value else int(value)
        if not isinstance(value, int | float) or isinstance(value, bool):
            return Unrepresentable(
                f"{label}: {key} is {render_value(value)}, not a number"
            )
        found[field] = value
    return built(label, lambda: kind.model_validate(found))


def _sla(label: str, sla: Mapping[str, Json]) -> Read[StaticSla]:
    return _from_numbers(f"{label} staticSLA", sla, SLA_FIELDS, StaticSla)


def _service_class(
    link: str, raw: dict[str, Json], *, with_sla: bool
) -> Read[tuple[str, ServiceClass]]:
    label = f"{link} class {raw.get('name')!r}"
    row = expect(label, raw, {}, {"bandwidthGuaranteed": False}) or typed(
        label, raw, _Class
    )
    if isinstance(row, Unrepresentable):
        return row
    sla = _sla(label, row.get("staticSLA", {})) if with_sla else None
    if isinstance(sla, Unrepresentable):
        return sla
    made = built(
        label,
        lambda: ServiceClass.model_validate(
            {
                "dscp": row["dscpTags"],
                "bandwidth_pct": row["bandwidthPct"],
                "default": row["defaultClassOfService"],
                "policing": row.get("policing", False),
                "static_sla": sla,
            }
        ),
    )
    return made if isinstance(made, Unrepresentable) else (row["name"], made)


def _classes(label: str, raw: dict[str, Json], row: _Link) -> Read[ClassesOfService]:
    rows = rows_at(raw, "classesOfService", "classesOfService")
    classes = read_keyed(
        rows,
        lambda item: _service_class(label, item, with_sla=row["staticSlaEnabled"]),
        lambda name: f"{label}: class {name!r} is listed twice",
    )
    if isinstance(classes, Unrepresentable):
        return classes
    strict = row.get("strictIpPrecedence", False)
    return built(
        label, lambda: ClassesOfService(strict_ip_precedence=strict, classes=classes)
    )


def _bandwidth(
    label: str, raw: dict[str, Json], row: _Link
) -> Read[ManualBandwidth | MeasuredBandwidth]:
    if (kind := row["bwMeasurement"]) != "USER_DEFINED":
        return MeasuredBandwidth(measured="burst" if kind == "STATIC" else "slow_start")
    return _from_numbers(label, raw, BANDWIDTH_FIELDS, ManualBandwidth)


def _link_mode(label: str, row: _Link) -> Read[LinkMode]:
    backup, standby = row["backupOnly"], row.get("hotStandby", False)
    if backup and standby:
        return Unrepresentable(f"{label}: backupOnly and hotStandby are both true")
    return "backup" if backup else "hot_standby" if standby else "active"


def _parts(label: str, raw: dict[str, Json], row: _Link) -> Read[dict[str, object]]:
    found: dict[str, object] = {}
    reads: dict[str, Read[object]] = {
        "bandwidth": _bandwidth(label, raw, row),
        "link_mode": _link_mode(label, row),
    }
    if row.get("classesofServiceEnabled", False):
        reads["classes_of_service"] = _classes(label, raw, row)
    elif row["staticSlaEnabled"]:
        reads["static_sla"] = _sla(label, row["staticSLA"])
    for field, read in reads.items():
        if isinstance(read, Unrepresentable):
            return read
        found[field] = read
    if found["link_mode"] != "active":
        found["min_active_links"] = row.get("minActiveLinks", 1)
    if row["mode"] == "PRIVATE" and (
        reachable := row.get("orchestratorServiceReachable", False)
    ):
        found["sdwan_reachable"] = reachable
        found["backup_reachable"] = row.get("orchestratorServiceReachableBackup", True)
    return found


def read_link(raw: dict[str, Json]) -> Read[tuple[str, WanLink]]:
    """One user-defined row as its name and link, or why it cannot be read."""
    label = f"WAN link {raw.get('name')!r}"
    row = expect(label, raw, {}, _STATED_ONLY_AS) or typed(label, raw, _Link)
    if isinstance(row, Unrepresentable):
        return row
    name = built(f"{label} name", lambda: _NAME.validate_python(row["name"]))
    if isinstance(name, Unrepresentable):
        return name
    parts = _parts(label, raw, row)
    if isinstance(parts, Unrepresentable):
        return parts
    link = built(
        label,
        lambda: WanLink.model_validate(
            {
                "mode": row["mode"].lower(),
                "interfaces": row["interfaces"],
                "description": row.get("description") or "",
                "source": row.get("sourceIpAddress") or None,
                "next_hop": row.get("nextHopIpAddress") or None,
                "access": row["type"].lower(),
                "vlan": row["vlanId"] if row["customVlanId"] else None,
                "mtu": row["MTU"],
                "path_mtu_discovery": not row.get("pmtudDisabled", False),
                "overhead_bytes": row["overheadBytes"],
                "dynamic_bandwidth": row["dynamicBwAdjustmentEnabled"],
                "udp_hole_punching": row["udpHolePunching"],
                **parts,
            }
        ),
    )
    return link if isinstance(link, Unrepresentable) else (name, link)


class _Ports(NamedTuple):
    wan: frozenset[str]
    """The edge's routed wan ports."""
    held: Mapping[str, str]
    """Why each LAG, and each override port whose role cannot be told, is held."""


def _held_roles(wire: EdgeWire, held: Mapping[str, str]) -> dict[str, Read[PortRole]]:
    found: dict[str, Read[PortRole]] = {}
    for raw in rows_at(module_data(wire, "deviceSettings"), "routedInterfaces"):
        if (port := raw.get("name")) in held and isinstance(port, str):
            overlay = PORT_OVERLAYS.get(raw.get("wanOverlay"))
            found[port] = overlay.role if overlay else Unrepresentable(held[port])
    return found


def _wan_ports(lan: EdgeLan) -> Read[_Ports]:
    ports = lan.profile_ports
    if isinstance(ports, Unrepresentable):
        return ports
    overrides = lan.ports
    if isinstance(overrides, Unrepresentable):
        return overrides
    taken = by_key(overrides)
    lags = lan.lags
    if isinstance(lags, Unrepresentable):
        return lags
    joined = by_key(lags)
    routed = effective_routed(ports, taken.value, joined.value)
    held = by_key(_held_roles(lan.wire, taken.held))
    roles = {port: mode.mode for port, mode in routed.items()} | held.value
    return _Ports(
        frozenset(port for port, role in roles.items() if role == "wan"),
        {**held.held, **joined.held},
    )


def wan_link_rows(wire: EdgeWire) -> list[dict[str, Json]]:
    """The link rows of the edge's WAN module; none when it has no WAN module."""
    return rows_at(wire.modules.get("WAN", {}), "data", "links")


def carries_no_link(wire: EdgeWire, port: str) -> bool:
    """Whether the edge takes *port* over as a LAG member or a LAN port."""
    row = named_row(rows_at(module_data(wire, "deviceSettings"), *ROUTED), port) or {}
    overlay = PORT_OVERLAYS.get(row.get("wanOverlay"))
    is_lan = overlay is not None and overlay.role == "lan"
    return row.get("slave") is True or (row.get("override") is True and is_lan)


def link_ports(
    rows: Iterable[Mapping[str, Json]], discovery: LinkDiscovery
) -> frozenset[str]:
    """The ports of a WAN module's link rows whose discovery is *discovery*."""
    return frozenset(
        port
        for row in rows
        if row.get("discovery") == discovery
        for port in as_list(row.get("interfaces"))
        if isinstance(port, str)
    )


def on_discovered_port(
    name: str, link: WanLink, discovered: frozenset[str]
) -> str | None:
    """Why link *name* cannot share a port with a discovered link, or None."""
    if shared := sorted(set(link.interfaces) & discovered):
        return (
            f"WAN link {name!r}: {', '.join(shared)} also carries a discovered"
            " link; a port carries one kind of link only"
        )
    return None


def _checked(
    links: dict[str, WanLink], ports: _Ports, discovered: frozenset[str]
) -> Read[dict[str, WanLink]]:
    for name, link in links.items():
        if held := sorted(set(link.interfaces) & ports.held.keys()):
            return Unrepresentable(f"WAN link {name!r}: {ports.held[held[0]]}")
        if outside := sorted(set(link.interfaces) - ports.wan):
            return Unrepresentable(
                f"WAN link {name!r}: {', '.join(outside)} is not a routed wan port"
                " on the edge"
            )
        if message := on_discovered_port(name, link, discovered):
            return Unrepresentable(message)
    if problems := wan_link_problems(("wan_links",), links):
        return Unrepresentable(
            "; ".join(f"{render_path(path)}: {message}" for path, message in problems)
        )
    return links


def _wan_links(lan: EdgeLan) -> Read[dict[str, WanLink] | None]:
    """The edge's user-defined links by name; None when it has none."""
    rows = wan_link_rows(lan.wire)
    kinds = [row.get("discovery") for row in rows]
    if unknown := [k for k in kinds if k not in get_args(LinkDiscovery.__value__)]:
        return Unrepresentable(
            f"{MODULE_NAMES['WAN']}: a link has discovery {render_value(unknown[0])}"
        )
    users = [
        row for row, kind in zip(rows, kinds, strict=True) if kind == "USER_DEFINED"
    ]
    if not users:
        return None
    ports = _wan_ports(lan)
    if isinstance(ports, Unrepresentable):
        return ports
    links = read_keyed(
        users,
        read_link,
        lambda name: f"WAN link {name!r}: the name is used by more than one link",
    )
    if isinstance(links, Unrepresentable):
        return links
    return _checked(links, ports, link_ports(rows, "AUTO_DISCOVERED"))


WAN_LINKS: Final = EdgeReadingField[dict[str, WanLink] | None](
    "wan_links", lambda lan: FieldRead(_wan_links(lan), {}), "WAN"
)
