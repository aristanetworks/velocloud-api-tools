"""An edge's view of its profile's model blocks, and the ports of its family."""

from collections.abc import Mapping
from typing import Final

from pyvelo.client.models.configuration.device_settings import families
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.segment_ids import (
    has_wan_overlay,
    interface_segment,
    subinterface_segment,
)
from pyvelo.engine.validate import PORT, Sets

MODELS: Final = "models"
ROUTED: Final = "routedInterfaces"
LAN: Final = "lan"
LAN_LISTS: Final = ("interfaces", "networks")


def block_view(settings: Json, model: str | None) -> Json:
    """The profile's device settings as an edge of *model* sees them."""
    held = settings.get(MODELS) if is_dict(settings) else None
    if not model or not is_dict(settings) or not is_dict(held):
        return settings
    key = families.block_key(model, held.keys())
    if key not in held:
        return settings
    block = held[key]
    view = {k: v for k, v in settings.items() if k != MODELS}
    if not is_dict(block):
        return view
    if ROUTED in block:
        routed = block[ROUTED]
        view[ROUTED] = [] if routed is None else routed
    lan = block.get(LAN)
    lan = lan if is_dict(lan) else {}
    taken = {w: lan[w] for w in LAN_LISTS if lan.get(w) is not None}
    if taken:
        own = view.get(LAN)
        view[LAN] = {**(own if is_dict(own) else {}), **taken}
    return view


def port_members(model: str | None) -> Sets:
    """The ports of *model*'s family as the ``port`` set, when the family is known."""
    family = families.family_of(model) if model else None
    if family is None or family not in families.FAMILIES:
        return {}
    names = (*(p.name for p in families.ports(family)), *families.also_stored(family))
    return {(PORT, None): frozenset(n.lower() for n in names)}


def network_interfaces(lan: Json) -> dict[int, list[str]]:
    """Each VLAN ID to the names of the enabled ports whose ``vlanIds`` hold it."""
    ports = lan.get(LAN_LISTS[0]) if is_dict(lan) else None
    found: dict[int, list[str]] = {}
    for port in ports if is_list(ports) else []:
        if not is_dict(port) or port.get("disabled") is True:
            continue
        name, vlans = port.get("name"), port.get("vlanIds")
        if not isinstance(name, str) or not is_list(vlans):
            continue
        for vlan in vlans:
            if type(vlan) is int:
                found.setdefault(vlan, []).append(name)
    return found


def lag_slaves(settings: Json) -> dict[str, str]:
    """Each port name to the LAG whose ``slaveInterfaces`` hold it."""
    rows = settings.get(ROUTED) if is_dict(settings) else None
    found: dict[str, str] = {}
    for row in rows if is_list(rows) else []:
        name = row.get("name") if is_dict(row) else None
        members = row.get("slaveInterfaces") if is_dict(row) else None
        if not isinstance(name, str) or not is_list(members):
            continue
        for member in members:
            port = member.get("name") if is_dict(member) else None
            if isinstance(port, str):
                found.setdefault(port, name)
    return found


def _rows(data: Json, key: str) -> list[dict[str, Json]]:
    value = data.get(key) if is_dict(data) else None
    return [row for row in value if is_dict(row)] if is_list(value) else []


def _segment_ids(
    rows: list[dict[str, Json]], key: str, parent: Json = None
) -> dict[str | int, set[int]]:
    found: dict[str | int, set[int]] = {}
    for row in rows:
        segment = (
            interface_segment(row)
            if parent is None
            else subinterface_segment(parent, row)
        )
        name = row.get(key)
        if isinstance(name, (str, int)) and segment is not None:
            found.setdefault(name, set()).add(segment)
    return found


def overlay_interfaces(settings: Json) -> frozenset[str]:
    """The lower-cased names of the routed interfaces with WAN overlay."""
    return frozenset(
        name.lower()
        for row in _rows(settings, ROUTED)
        if has_wan_overlay(row) and isinstance(name := row.get("name"), str)
    )


def interface_segments(settings: Json) -> Mapping[str, frozenset[int]]:
    """The segments served by each effective interface, keyed as references are."""
    result: dict[str, set[int]] = {}
    if not is_dict(settings):
        return {}
    routed = _rows(settings, ROUTED)
    for name, segments in _segment_ids(routed, "name").items():
        if isinstance(name, str):
            result.setdefault(name.lower(), set()).update(segments)
    for parent in routed:
        name = parent.get("name")
        if isinstance(name, str):
            for sub, segments in _segment_ids(
                _rows(parent, "subinterfaces"), "subinterfaceId", parent
            ).items():
                result.setdefault(f"{name.lower()}:{sub}", set()).update(segments)
    _switched_segments(settings.get(LAN), result)
    loopbacks = settings.get("loopbackInterfaces")
    if is_dict(loopbacks):
        held = [{"name": key, **row} for key, row in loopbacks.items() if is_dict(row)]
        for name, segments in _segment_ids(held, "name").items():
            if isinstance(name, str):
                result.setdefault(name.lower(), set()).update(segments)
    return {name: frozenset(segments) for name, segments in result.items()}


def _switched_segments(lan: Json, result: dict[str, set[int]]) -> None:
    networks = _segment_ids(_rows(lan, "networks"), "vlanId")
    for row in _rows(lan, "interfaces"):
        name, vlans = row.get("name"), row.get("vlanIds")
        if not isinstance(name, str) or not is_list(vlans):
            continue
        served = {
            sid for vlan in vlans if type(vlan) is int for sid in networks.get(vlan, ())
        }
        if served:
            result.setdefault(name.lower(), set()).update(served)
