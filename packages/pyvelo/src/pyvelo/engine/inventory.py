"""An edge's view of its profile's model blocks, and the ports of its family."""

from typing import Final

from pyvelo.client.models.configuration.device_settings import families
from pyvelo.engine.json import Json, is_dict, is_list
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
