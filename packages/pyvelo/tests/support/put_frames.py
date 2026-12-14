from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Final

from put_context import Wire
from pyvelo.config.bindings.cloud_security_get import PROVIDER_REF
from pyvelo.config.bindings.helpers import as_list, rows_at, segment_name
from pyvelo.config.bindings.interfaces_get import ROLES
from pyvelo.config.bindings.interfaces_put import port_template
from pyvelo.config.model.common import lan_ports
from pyvelo.config.snapshot import EdgeWire, ProfileWire
from pyvelo.core.json import Json, copy_json, is_dict
from pyvelo.wire.families import FAMILIES

type Rows = dict[object, dict[str, Json]]


@dataclass(frozen=True)
class Frame:
    module: str
    rows: Callable[[dict[str, Json]], Rows]
    mapped: frozenset[str]
    rest: Callable[[dict[str, Json]], Json]
    refs: frozenset[str] = frozenset()


def kind_of(wire: Wire) -> str:
    match wire:
        case ProfileWire():
            return "Profile"
        case EdgeWire():
            return "Edge"
        case _:
            return "AddressGroup"


def modules_of(wire: Wire) -> Mapping[str, dict[str, Json]]:
    if isinstance(wire, ProfileWire | EdgeWire):
        return wire.modules
    return {"object": {"data": wire}}


def data_of(wire: Wire, module: str) -> dict[str, Json]:
    found = modules_of(wire)[module]["data"]
    if not is_dict(found):
        raise TypeError(f"module {module} holds no data object")
    return found


def _refs(wire: Wire, module: str) -> dict[str, Json]:
    found = modules_of(wire)[module].get("refs")
    return found if is_dict(found) else {}


def without(item: dict[str, Json], mapped: frozenset[str]) -> dict[str, Json]:
    kept = copy_json(item)
    for dotted in mapped:
        *parents, last = dotted.split(".")
        at: Json = kept
        for key in parents:
            at = at.get(key) if is_dict(at) else None
        if is_dict(at):
            at.pop(last, None)
    return kept


PORT_LISTS: Final = (("lan", "interfaces"), ("routedInterfaces",))


def _vlan_rows(data: dict[str, Json]) -> Rows:
    return {row.get("vlanId"): row for row in rows_at(data, "lan", "networks")}


def _without_vlans(data: dict[str, Json]) -> Json:
    return without(data, frozenset({"lan.networks"}))


def _blocks(data: dict[str, Json]) -> dict[str, dict[str, Json]]:
    models = data.get("models")
    found = models if is_dict(models) else {}
    return {f: b for f, b in found.items() if is_dict(b) and f in FAMILIES}


def _rebuilt_role(family: str, row: dict[str, Json]) -> Json:
    role = ROLES.get(row.get("wanOverlay"))
    if role is None or port_template(f"routed_{role}_port", family) is None:
        return None
    return role


def _port_rows(data: dict[str, Json]) -> Rows:
    return {
        (family, ".".join(path), name, _rebuilt_role(family, row)): row
        for family, block in _blocks(data).items()
        for path in PORT_LISTS
        for row in rows_at(block, *path)
        if (name := row.get("name")) in lan_ports(family)
    }


def _without_ports(data: dict[str, Json]) -> Json:
    kept = copy_json(data)
    for family, block in _blocks(kept).items():
        for *parents, last in PORT_LISTS:
            at: Json = block
            for key in parents:
                at = at.get(key) if is_dict(at) else None
            if is_dict(at) and isinstance(rows := at.get(last), list):
                at[last] = [
                    r
                    for r in rows
                    if not (is_dict(r) and r.get("name") in lan_ports(family))
                ]
    return kept


def _routed_rows(data: dict[str, Json]) -> Rows:
    return {row.get("name"): row for row in rows_at(data, "routedInterfaces")}


def _without_routed(data: dict[str, Json]) -> Json:
    return without(data, frozenset({"routedInterfaces"}))


def _bgp_rows(data: dict[str, Json]) -> Rows:
    return {
        segment_name(entry): {"bgp": block}
        for entry in as_list(data.get("segments"))
        if is_dict(entry) and is_dict(block := entry.get("bgp"))
    }


def _without_bgp(data: dict[str, Json]) -> Json:
    kept = copy_json(data)
    for entry in as_list(kept.get("segments")):
        if is_dict(entry):
            entry.pop("bgp", None)
            entry.pop("routeMapsVersion", None)
    return kept


def _segment_blocks(key: str) -> Callable[[dict[str, Json]], Rows]:
    def rows(data: dict[str, Json]) -> Rows:
        return {
            segment_name(entry): block
            for entry in as_list(data.get("segments"))
            if is_dict(entry) and is_dict(block := entry.get(key))
        }

    return rows


def _without_segment_blocks(key: str) -> Callable[[dict[str, Json]], Json]:
    def rest(data: dict[str, Json]) -> Json:
        kept = copy_json(data)
        for entry in as_list(kept.get("segments")):
            if is_dict(entry):
                entry.pop(key, None)
        return kept

    return rest


EDGE_POOL: Final = frozenset(
    {"cidrIp", "cidrPrefix", "netmask", "baseDhcpAddr", "numDhcpAddr", "staticReserved"}
)

FRAMES: Final[dict[tuple[str, str], Frame]] = {
    ("Profile", "vlans"): Frame(
        "deviceSettings",
        _vlan_rows,
        frozenset(
            {
                "name",
                "segmentId",
                "bindEdgeAddress",
                "cidrIp",
                "cidrPrefix",
                "netmask",
                "baseDhcpAddr",
                "numDhcpAddr",
                "staticReserved",
                "advertise",
                "dhcp.leaseTimeSeconds",
            }
        ),
        _without_vlans,
    ),
    ("Profile", "models"): Frame(
        "deviceSettings",
        _port_rows,
        frozenset(
            {
                "portMode",
                "vlanIds",
                "untaggedVlan",
                "disabled",
                "wanOverlay",
                "v6Detail.wanOverlay",
                "addressing.type",
                "segmentId",
                "natDirect",
                "edgeToEdgeEncryption",
                "advertise",
                "underlayAccounting",
            }
        ),
        _without_ports,
    ),
    ("Profile", "vpn"): Frame(
        "deviceSettings",
        _segment_blocks("vpn"),
        frozenset(
            {
                "enabled",
                "edgeToEdgeHub.enabled",
                "edgeToEdgeHub.vpnHubs",
                "backHaulEdges",
                "conditionalBackhaul",
            }
        ),
        _without_segment_blocks("vpn"),
    ),
    ("Profile", "cloud_security"): Frame(
        "deviceSettings",
        _segment_blocks("css"),
        frozenset({"enabled", "provider", "config"}),
        _without_segment_blocks("css"),
        frozenset({PROVIDER_REF}),
    ),
    ("Edge", "vlans"): Frame("deviceSettings", _vlan_rows, EDGE_POOL, _without_vlans),
    ("Edge", "interfaces"): Frame(
        "deviceSettings",
        _routed_rows,
        frozenset(
            {
                "addressing.cidrIp",
                "addressing.cidrPrefix",
                "addressing.netmask",
                "addressing.gateway",
                "override",
                "dhcpServer",
                "v6Detail.dhcpServer.ip",
                "v6Detail.dhcpServer.options",
                "v6Detail.dhcpServer.prefixDelegation",
            }
        ),
        _without_routed,
    ),
    ("Edge", "bgp"): Frame(
        "deviceSettings",
        _bgp_rows,
        frozenset(
            f"bgp.{key}"
            for key in ("enabled", "override", "ASN", "asn", "neighbors", "filters")
        ),
        _without_bgp,
    ),
}


def _outside(before: Wire, after: Wire) -> list[str]:
    if isinstance(before, ProfileWire | EdgeWire) and isinstance(
        after, ProfileWire | EdgeWire
    ):
        problems = [] if before.record == after.record else ["record"]
        if isinstance(before, EdgeWire) and isinstance(after, EdgeWire):
            problems += [] if before.profile == after.profile else ["profile"]
        return problems
    return []


def frame_violations(frame: Frame, before: Wire, after: Wire) -> list[str]:
    problems = _outside(before, after)
    old, new = modules_of(before), modules_of(after)
    problems += [
        f"module {name}"
        for name in sorted(old.keys() | new.keys())
        if name != frame.module and old.get(name) != new.get(name)
    ]
    data_before, data_after = (
        data_of(before, frame.module),
        data_of(after, frame.module),
    )
    if frame.rest(data_before) != frame.rest(data_after):
        problems.append(f"{frame.module}: outside the slice")
    refs_before, refs_after = _refs(before, frame.module), _refs(after, frame.module)
    problems += [
        f"{frame.module}: ref {ref}"
        for ref in sorted(refs_before.keys() | refs_after.keys())
        if ref not in frame.refs and refs_before.get(ref) != refs_after.get(ref)
    ]
    rows_before, rows_after = frame.rows(data_before), frame.rows(data_after)
    problems += [
        f"{frame.module}: unmapped keys of {key!r}"
        for key in rows_before.keys() & rows_after.keys()
        if without(rows_before[key], frame.mapped)
        != without(rows_after[key], frame.mapped)
    ]
    return problems
