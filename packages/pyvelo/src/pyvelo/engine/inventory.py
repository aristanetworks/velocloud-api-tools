"""An edge's view of its profile's model blocks, and the ports of its family."""

from typing import Final

from pyvelo.client.models.configuration.device_settings import families
from pyvelo.engine.json import Json, is_dict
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
