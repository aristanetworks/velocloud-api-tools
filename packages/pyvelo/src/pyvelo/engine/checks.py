import json
from typing import Final

from pyvelo.engine.json import Json, is_dict, is_list

type _Hub = tuple[str, str]

_HUB_LIST: Final = ("edgeToEdgeHub", "vpnHubs")
_BRIDGE_LIST: Final = ("edgeToEdgeDetail", "vpnHubs")
_BACKHAUL_LIST: Final = ("backHaulEdges",)


def _at(vpn: Json, steps: tuple[str, ...]) -> Json | None:
    found: Json = vpn
    for step in steps:
        if not is_dict(found) or step not in found:
            return None
        found = found[step]
    return found


def _on(vpn: Json, steps: tuple[str, ...], *, absent: bool) -> bool:
    found = _at(vpn, steps)
    return absent if found is None else found is True


def _hubs(vpn: Json, steps: tuple[str, ...]) -> list[_Hub]:
    held = _at(vpn, steps)
    return [_key(hub) for hub in held] if is_list(held) else []


def _text(value: Json) -> str:
    return (
        value.lower() if isinstance(value, str) else json.dumps(value, sort_keys=True)
    )


def _key(hub: Json) -> _Hub:
    if not is_dict(hub):
        return "", _text(hub)
    return _text(hub.get("type")), _text(hub.get("logicalId"))


def _lists(vpn: Json) -> tuple[list[_Hub], ...]:
    return tuple(
        _hubs(vpn, steps) for steps in (_HUB_LIST, _BRIDGE_LIST, _BACKHAUL_LIST)
    )


def hub_list_needs_flag(vpn: Json) -> tuple[str, ...]:
    enabled = _on(vpn, ("edgeToEdgeHub", "enabled"), absent=False)
    listed = bool(_hubs(vpn, _HUB_LIST))
    if listed and not enabled:
        return ("hub_list_needs_flag",)
    if enabled and not listed:
        return ("hub_flag_needs_list",)
    return ()


def hub_repeated(vpn: Json) -> tuple[str, ...]:
    repeated = any(len(set(hubs)) != len(hubs) for hubs in _lists(vpn))
    return ("hub_repeated",) if repeated else ()


def bridge_needs_hub(vpn: Json) -> tuple[str, ...]:
    through_hubs = _on(vpn, ("edgeToEdge",), absent=False) and not _on(
        vpn, ("edgeToEdgeDetail", "useCloudGateway"), absent=True
    )
    return (
        ("bridge_needs_hub",) if through_hubs and not _hubs(vpn, _BRIDGE_LIST) else ()
    )


def hub_not_on_hub_list(vpn: Json) -> tuple[str, ...]:
    hubs, bridges, backhaul = _lists(vpn)
    listed = set(hubs)
    outside = any(hub not in listed for hub in (*bridges, *backhaul))
    return ("hub_not_on_hub_list",) if outside else ()


def hubs_need_vpn(vpn: Json) -> tuple[str, ...]:
    filled = any(_lists(vpn))
    return (
        ("hubs_need_vpn",)
        if filled and not _on(vpn, ("enabled",), absent=False)
        else ()
    )
