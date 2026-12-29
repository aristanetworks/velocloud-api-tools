"""Reads of a profile's VPN per segment: hubs, backhaul and conditional backhaul."""

from collections.abc import Mapping
from typing import Final, TypedDict

from pyvelo.core.json import Json, is_dict
from pyvelo.manage.bindings.base import (
    KeyedBinding,
    Names,
    Read,
    Unrepresentable,
)
from pyvelo.manage.bindings.helpers import (
    SEGMENT_REF,
    as_list,
    as_object,
    built,
    expect,
    per_segment,
    refs,
    segment_refs,
    typed,
    unknown_key,
)
from pyvelo.manage.identity import ConfiguredWire
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.profile import Vpn
from pyvelo.manage.operations.record import Shown
from pyvelo.manage.operations.roles import EnableBackhaul, EnableHub
from pyvelo.manage.snapshot import ProfileWire
from pyvelo.wire.row_tables import BLOCK_OFF

HUB_REF: Final = "deviceSettings:vpn:edgeHub"
TYPICAL: Final[dict[str, Json]] = {
    "edgeToDataCenter": False,
    "edgeToEdge": False,
    "ref": "deviceSettings:vpn:dataCenter",
}
TYPICAL_DETAIL: Final[dict[str, Json]] = {
    "autoSelectVpnHubs": False,
    "dynamic": {
        "enabled": True,
        "isolation": BLOCK_OFF,
        "timeout": 180,
        "type": "DIRECT",
    },
    "encryptionProtocol": "GROUP_IPSEC",
    "isolation": BLOCK_OFF,
    "isolationGroupId": None,
    "isolationGroups": [],
    "profileIsolation": {
        "enabled": False,
        "isolateDynamic": True,
        "profileLogicalId": None,
    },
    "useCloudGateway": True,
    "vpnHubs": [],
}
TYPICAL_ENTRY: Final[dict[str, Json]] = {"type": "edgeHub"}
ENTRY_KEYS: Final = frozenset({"logicalId", "name", "type"})


class _Entry(TypedDict):
    logicalId: str
    type: str


def edge_name(label: str, logical_id: str, names: Names) -> Read[str]:
    """The name of the edge with *logical_id*, or why none has it."""
    name = names.edges.get(logical_id)
    if name is None:
        return Unrepresentable(f"{label}: no edge has logicalId {logical_id!r}")
    return name


def hub_services(
    wire: ConfiguredWire, segment: str, edge_logical_id: str
) -> list[Json]:
    """The logicalId of each of the segment's hub service rows for the edge."""
    return [
        row.get("logicalId")
        for row in segment_refs(wire, HUB_REF, segment)
        if as_object(row.get("data")).get("logicalId") == edge_logical_id
    ]


def hub_objects(wire: ProfileWire, names: Names) -> dict[tuple[str, str], bool]:
    """Whether each edgeHub object listed, by segment and hub edge, has backhaul."""
    segments = {
        name
        for row in refs(wire, "deviceSettings", SEGMENT_REF)
        if isinstance(name := row.get("name"), str)
    }
    found: dict[tuple[str, str], bool] = {}
    for segment in sorted(segments):
        for row in segment_refs(wire, HUB_REF, segment):
            service = row.get("logicalId")
            hub = as_object(row.get("data")).get("logicalId")
            if not isinstance(service, str) or not isinstance(hub, str):
                continue
            roles, edge = names.hub_roles.get(service), names.edges.get(hub)
            if roles is not None and edge is not None:
                found[segment, edge] = roles.get("backHaulEdge") is True
    return found


def hub_key(name: str) -> ResourceKey:
    """The key of the hub edge *name*, as role calls name it."""
    return ResourceKey("Edge", name)


def shown_roles(
    profile: ResourceKey, objects: Mapping[tuple[str, str], bool]
) -> frozenset[EnableHub | EnableBackhaul]:
    """The role calls *profile*'s hub objects show done, from hub_objects."""
    hubs = {(s, hub_key(h)): b for (s, h), b in objects.items()}
    return frozenset(
        {
            *(EnableHub(profile, hub, s) for s, hub in hubs),
            *(EnableBackhaul(profile, hub, s) for (s, hub), b in hubs.items() if b),
        }
    )


def _edges(label: str, raw: Json, names: Names) -> Read[tuple[str, ...]]:
    found: list[str] = []
    for item in as_list(raw):
        if not is_dict(item):
            return Unrepresentable(f"{label}: an entry is not an object")
        entry = unknown_key(label, item, ENTRY_KEYS) or typed(label, item, _Entry)
        if isinstance(entry, Unrepresentable):
            return entry
        if problem := expect(label, item, TYPICAL_ENTRY):
            return problem
        name = edge_name(label, entry["logicalId"], names)
        if isinstance(name, Unrepresentable):
            return name
        found.append(name)
    return tuple(found)


def _dormant(detail: dict[str, Json]) -> dict[str, Json]:
    dynamic = as_object(TYPICAL_DETAIL["dynamic"])
    stated = as_object(detail.get("dynamic")).get("enabled")
    cloud = detail.get("useCloudGateway")
    return {
        **TYPICAL_DETAIL,
        "dynamic": {**dynamic, "enabled": stated if isinstance(stated, bool) else True},
        "useCloudGateway": cloud if isinstance(cloud, bool) else True,
    }


def _roles_problem(
    wire: ProfileWire, segment: str, vpn: Vpn, names: Names
) -> Unrepresentable | None:
    logical_ids = {name: logical_id for logical_id, name in names.edges.items()}
    for hub in dict.fromkeys((*vpn.hubs, *vpn.backhaul)):
        listed = hub_services(wire, segment, logical_ids[hub])
        roles = names.hub_roles.get(str(listed[0])) if len(listed) == 1 else None
        if roles is None:
            return Unrepresentable(f"hub {hub!r} has no hub service")
        expected: dict[str, Json] = {"edgeToEdgeBridge": False}
        if hub in vpn.hubs:
            expected["edgeHub"] = True
        if problem := expect(f"hub {hub!r} service roles", roles, expected):
            return problem
    return None


def _unmodelled(block: Mapping[str, Json]) -> Unrepresentable | None:
    """The first setting of VPN *block* that no `Vpn` can state."""
    detail = as_object(block.get("edgeToEdgeDetail"))
    return expect("VPN", block, TYPICAL) or expect(
        "VPN edgeToEdgeDetail", detail, _dormant(detail)
    )


def dormant_vpn_problem(entry: Mapping[str, Json]) -> Unrepresentable | None:
    """What turning on the VPN that segment *entry* has off brings back."""
    block = entry.get("vpn")
    if not is_dict(block) or block.get("enabled") is True:
        return None
    return _unmodelled(block)


def _vpn(
    wire: ProfileWire, segment: str, block: Mapping[str, Json], names: Names
) -> Read[Vpn]:
    hub_list = as_object(block.get("edgeToEdgeHub"))
    if problem := _unmodelled(block):
        return problem
    hubs = _edges("VPN hub", hub_list.get("vpnHubs"), names)
    if isinstance(hubs, Unrepresentable):
        return hubs
    if problem := expect(
        "VPN edgeToEdgeHub", hub_list, {"enabled": bool(hubs), "ref": HUB_REF}
    ):
        return problem
    backhaul = _edges("VPN backhaul", block.get("backHaulEdges"), names)
    if isinstance(backhaul, Unrepresentable):
        return backhaul
    vpn = built(
        "VPN",
        lambda: Vpn(
            hubs=hubs,
            backhaul=backhaul,
            conditional_backhaul=block.get("conditionalBackhaul") is True,
        ),
    )
    if isinstance(vpn, Unrepresentable):
        return vpn
    return _roles_problem(wire, segment, vpn, names) or vpn


def _vpns(wire: ProfileWire, names: Names) -> Read[dict[str, Read[Vpn | None]]]:
    """The VPN of each segment that has it on; segments with VPN off are left out."""

    def segment(name: str, entry: dict[str, Json]) -> Read[Vpn | None] | None:
        block = entry.get("vpn")
        if not is_dict(block) or block.get("enabled") is not True:
            return None
        return _vpn(wire, name, block, names)

    return per_segment(wire, "deviceSettings", segment)


VPN: Final = KeyedBinding[ProfileWire, Vpn | None]("vpn", _vpns, "deviceSettings")


def shown_vpn(shown: Shown, profile: ResourceKey, segment: str) -> Vpn:
    """The hubs and backhaul hubs that the roles *shown* give *profile*'s segment."""
    roles = [
        op
        for op in shown
        if isinstance(op, EnableHub | EnableBackhaul)
        and (op.resource, op.segment) == (profile, segment)
    ]
    return Vpn(
        hubs=tuple(sorted(r.hub.name for r in roles if isinstance(r, EnableHub))),
        backhaul=tuple(
            sorted(r.hub.name for r in roles if isinstance(r, EnableBackhaul))
        ),
    )
