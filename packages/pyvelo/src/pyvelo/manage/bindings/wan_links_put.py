"""Writes of an edge's user-defined WAN links into its WAN module.

Aspect: link fields read together and the row keys that state them; an edit writes
an aspect's keys only when the row's reading of those fields differs, so values the
reading does not show (a VLAN ID with custom VLAN off, say) stay as stored.
"""

import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from decimal import Decimal
from functools import cache
from ipaddress import IPv4Address
from typing import Final, NamedTuple

from pyvelo.core.json import Json, copy_json, is_dict, json_strings
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.desired import Desired, PutError
from pyvelo.manage.bindings.helpers import as_object, rows_at
from pyvelo.manage.bindings.put_helpers import put_keyed, stamped, with_module
from pyvelo.manage.bindings.wan_links_get import (
    BANDWIDTH_FIELDS,
    SLA_FIELDS,
    link_ports,
    on_discovered_port,
    read_link,
)
from pyvelo.manage.model.wan_link import (
    ManualBandwidth,
    ServiceClass,
    StaticSla,
    WanLink,
)
from pyvelo.manage.snapshot import MODULE_NAMES, EdgeWire, Module

type _Write = Callable[[dict[str, Json], WanLink], None]

_USER_DEFINED: Final = "USER_DEFINED"
_NO_SLA: Final = StaticSla(latency_ms=0, jitter_ms=0, loss_pct=0)
_MEASURED: Final[Mapping[str, str]] = {"slow_start": "SLOW_START", "burst": "STATIC"}


class _Wanted(NamedTuple):
    name: str
    link: WanLink


@dataclass(frozen=True)
class _Aspect:
    fields: tuple[str, ...]
    write: _Write


def _text(number: float) -> str:
    return (
        str(number) if isinstance(number, int) else format(Decimal(repr(number)), "f")
    )


def _sla(sla: StaticSla, number: Callable[[float], Json]) -> dict[str, Json]:
    values = sla.model_dump()
    return {key: number(values[field]) for key, field in SLA_FIELDS.items()}


def _address(address: IPv4Address | None) -> str:
    return "" if address is None else str(address)


def _mode(row: dict[str, Json], link: WanLink) -> None:
    row["mode"] = link.mode.upper()
    if link.mode == "private":
        row["orchestratorServiceReachable"] = link.sdwan_reachable
        if link.sdwan_reachable:
            row["orchestratorServiceReachableBackup"] = link.backup_reachable


def _vlan(row: dict[str, Json], link: WanLink) -> None:
    row["customVlanId"] = link.vlan is not None
    if link.vlan is not None:
        row["vlanId"] = link.vlan


def _bandwidth(row: dict[str, Json], link: WanLink) -> None:
    bandwidth = link.bandwidth
    if isinstance(bandwidth, ManualBandwidth):
        row["bwMeasurement"] = _USER_DEFINED
        values = bandwidth.model_dump()
        row |= {key: _text(values[field]) for key, field in BANDWIDTH_FIELDS.items()}
    else:
        row["bwMeasurement"] = _MEASURED[bandwidth.measured]


def _link_mode(row: dict[str, Json], link: WanLink) -> None:
    row["backupOnly"] = link.link_mode == "backup"
    row["hotStandby"] = link.link_mode == "hot_standby"
    if link.link_mode != "active":
        row["minActiveLinks"] = link.min_active_links


def _class_row(
    held: dict[str, Json] | None, name: str, found: ServiceClass
) -> dict[str, Json]:
    row = (
        copy_json(held)
        if held is not None
        else {"bandwidthGuaranteed": False, "id": str(uuid.uuid4())}
    )
    row |= {
        "name": name,
        "dscpTags": list[Json](found.dscp),
        "bandwidthPct": found.bandwidth_pct,
        "defaultClassOfService": found.default,
        "policing": found.policing,
    }
    if found.static_sla is not None:
        row["staticSLA"] = _sla(found.static_sla, lambda number: number)
    elif held is None:
        row["staticSLA"] = _sla(_NO_SLA, lambda number: number)
    return row


@cache
def _ui_class_block() -> dict[str, Json]:
    return as_object(stamped("wan_link_row")["classesOfService"])


def _service(row: dict[str, Json], link: WanLink) -> None:
    classes = link.classes_of_service
    row["classesofServiceEnabled"] = classes is not None
    if classes is None:
        row["staticSlaEnabled"] = link.static_sla is not None
        if link.static_sla is not None:
            row["staticSLA"] = _sla(link.static_sla, _text)
        return
    block = as_object(row.get("classesOfService")) or copy_json(_ui_class_block())
    held = {r.get("name"): r for r in rows_at(block, "classesOfService")}
    rows = [_class_row(held.get(name), name, c) for name, c in classes.classes.items()]
    written: dict[str, Json] = {**block, "classesOfService": list[Json](rows)}
    row["classesOfService"] = written
    row["strictIpPrecedence"] = classes.strict_ip_precedence
    row["staticSlaEnabled"] = any(
        found.static_sla is not None for found in classes.classes.values()
    )


def _plain(field: str, key: str, value: Callable[[WanLink], Json]) -> _Aspect:
    def write(row: dict[str, Json], link: WanLink) -> None:
        row[key] = value(link)

    return _Aspect((field,), write)


def _source(row: dict[str, Json], link: WanLink) -> None:
    row["sourceIpAddress"] = _address(link.source)
    row["nextHopIpAddress"] = _address(link.next_hop)


_ASPECTS: Final[tuple[_Aspect, ...]] = (
    _Aspect(("mode", "sdwan_reachable", "backup_reachable"), _mode),
    _plain("interfaces", "interfaces", lambda link: list[Json](link.interfaces)),
    _plain("description", "description", lambda link: link.description),
    _plain("access", "type", lambda link: link.access.upper()),
    _Aspect(("source", "next_hop"), _source),
    _Aspect(("vlan",), _vlan),
    _Aspect(("bandwidth",), _bandwidth),
    _Aspect(("link_mode", "min_active_links"), _link_mode),
    _Aspect(("static_sla", "classes_of_service"), _service),
    _plain("mtu", "MTU", lambda link: link.mtu),
    _plain(
        "path_mtu_discovery", "pmtudDisabled", lambda link: not link.path_mtu_discovery
    ),
    _plain("overhead_bytes", "overheadBytes", lambda link: link.overhead_bytes),
    _plain(
        "dynamic_bandwidth",
        "dynamicBwAdjustmentEnabled",
        lambda link: link.dynamic_bandwidth,
    ),
    _plain("udp_hole_punching", "udpHolePunching", lambda link: link.udp_hole_punching),
)


def _reading(row: dict[str, Json]) -> WanLink:
    found = read_link(row)
    if isinstance(found, Unrepresentable):
        raise PutError(found.reason)
    return found[1]


def _differing(row: dict[str, Json], link: WanLink) -> list[_Aspect]:
    held = _reading(row)
    return [
        aspect
        for aspect in _ASPECTS
        if held.model_dump(include=set(aspect.fields))
        != link.model_dump(include=set(aspect.fields))
    ]


def _same(row: dict[str, Json], wanted: _Wanted) -> bool:
    return row.get("name") == wanted.name and not _differing(row, wanted.link)


def _patch(row: dict[str, Json], wanted: _Wanted) -> None:
    for aspect in _differing(row, wanted.link):
        aspect.write(row, wanted.link)
    row["name"] = wanted.name


def _stamp(_: str, wanted: _Wanted) -> dict[str, Json]:
    row = stamped(
        "wan_link_row",
        internalId=str(uuid.uuid4()),
        logicalId=str(uuid.uuid4()),
    )
    row["name"] = wanted.name
    for aspect in _ASPECTS:
        aspect.write(row, wanted.link)
    return row


def _user_name(row: dict[str, Json]) -> str | None:
    name = row.get("name")
    return (
        name
        if row.get("discovery") == _USER_DEFINED and isinstance(name, str)
        else None
    )


def _by_row(
    rows: list[dict[str, Json]], value: Mapping[str, WanLink]
) -> dict[str, _Wanted]:
    held = {name for row in rows if (name := _user_name(row)) is not None}
    found: dict[str, _Wanted] = {}
    for name, link in value.items():
        old = link.renamed_from
        at = old if name not in held and old is not None and old in held else name
        if at in found:
            raise PutError(
                f"WAN link {at!r} is named by {found[at].name!r} and {name!r}"
            )
        if at == name and old is not None and old != name and old in held:
            raise PutError(
                f"WAN link {name!r}: renamed_from {old!r}, but {name!r} is already"
                " a link; drop renamed_from or remove one of them"
            )
        found[at] = _Wanted(name, link)
    return found


def _used_ids(rows: Iterable[dict[str, Json]]) -> dict[str, str]:
    """A label for each user link and class in *rows*, by the ID settings use."""
    found: dict[str, str] = {}
    for row in rows:
        if (name := _user_name(row)) is None:
            continue
        label = f"WAN link {name!r}"
        if isinstance(link_id := row.get("internalId"), str):
            found[link_id] = label
        for item in rows_at(as_object(row.get("classesOfService")), "classesOfService"):
            if isinstance(class_id := item.get("id"), str):
                found[class_id] = f"{label} class {item.get('name')!r}"
    return found


def _refuse_dangling(
    held: Mapping[str, str],
    written: Iterable[dict[str, Json]],
    others: Mapping[Module, dict[str, Json]],
) -> None:
    removed = held.keys() - _used_ids(written).keys()
    if not removed:
        return
    for module, settings in others.items():
        if used := sorted(removed & set(json_strings(settings))):
            raise PutError(
                f"{held[used[0]]} would be removed, but the edge's"
                f" {MODULE_NAMES[module]} module still uses it; remove that use first"
            )


def put_wan_links(
    wire: EdgeWire, value: Mapping[str, WanLink] | None, ctx: Desired
) -> EdgeWire:
    """*wire* with exactly *value*'s user-defined WAN links; discovered links kept."""
    del ctx

    def change(module: dict[str, Json]) -> None:
        data = module.get("data")
        if not is_dict(data):
            raise PutError(f"the {MODULE_NAMES['WAN']} module holds no data object")
        rows = rows_at(data, "links")
        held = _used_ids(rows)
        discovered = link_ports(rows, "AUTO_DISCOVERED")
        for name, link in (value or {}).items():
            if message := on_discovered_port(name, link, discovered):
                raise PutError(message)
        written = put_keyed(
            rows,
            _by_row(rows, value or {}),
            _user_name,
            _same,
            _patch,
            _stamp,
            ordered=False,
        )
        _refuse_dangling(
            held,
            written,
            {
                other: wire.modules[other]
                for other in MODULE_NAMES
                if other != "WAN" and other in wire.modules
            },
        )
        if written or "links" in data:
            data["links"] = list[Json](written)

    return with_module(wire, "WAN", change)
