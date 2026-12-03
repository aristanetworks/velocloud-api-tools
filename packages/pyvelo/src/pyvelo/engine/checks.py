import json
from collections.abc import Mapping
from typing import Final

from pyvelo.engine.json import Json, is_dict, is_list

type _Hub = tuple[str, str]
type Broken = tuple[tuple[str, Mapping[str, Json]], ...]

_LISTS: Final = {
    "hub": ("edgeToEdgeHub", "vpnHubs"),
    "bridge": ("edgeToEdgeDetail", "vpnHubs"),
    "backhaul": ("backHaulEdges",),
}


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
    kind = hub.get("type")
    written = kind if isinstance(kind, str) else json.dumps(kind)
    return written, _text(hub.get("logicalId"))


def _lists(vpn: Json) -> dict[str, list[_Hub]]:
    return {role: _hubs(vpn, steps) for role, steps in _LISTS.items()}


def _data(role: str, hub: _Hub) -> Mapping[str, Json]:
    return {"list": role, "type": hub[0], "hubs": [hub[1]]}


def _each(rule: str, listed: dict[str, list[_Hub]]) -> Broken:
    found = {(role, hub[1], hub[0]) for role, hubs in listed.items() for hub in hubs}
    return tuple(
        (rule, _data(role, (kind, logical))) for role, logical, kind in sorted(found)
    )


def hub_list_needs_flag(vpn: Json) -> Broken:
    enabled = _on(vpn, ("edgeToEdgeHub", "enabled"), absent=False)
    lists = _lists(vpn)
    if lists["hub"] and not enabled:
        return _each("hub_list_needs_flag", lists)
    if enabled and not lists["hub"]:
        return (("hub_flag_needs_list", {}),)
    return ()


def hub_repeated(vpn: Json) -> Broken:
    repeated: dict[str, list[_Hub]] = {}
    for role, hubs in _lists(vpn).items():
        seen: set[_Hub] = set()
        for hub in hubs:
            if hub in seen:
                repeated.setdefault(role, []).append(hub)
            seen.add(hub)
    return _each("hub_repeated", repeated)


def bridge_needs_hub(vpn: Json) -> Broken:
    through_hubs = _on(vpn, ("edgeToEdge",), absent=False) and not _on(
        vpn, ("edgeToEdgeDetail", "useCloudGateway"), absent=True
    )
    return (
        (("bridge_needs_hub", {}),)
        if through_hubs and not _lists(vpn)["bridge"]
        else ()
    )


def hub_not_on_hub_list(vpn: Json) -> Broken:
    lists = _lists(vpn)
    listed = set(lists["hub"])
    outside = {
        role: [hub for hub in lists[role] if hub not in listed]
        for role in ("bridge", "backhaul")
    }
    return _each("hub_not_on_hub_list", outside)


def hubs_need_vpn(vpn: Json) -> Broken:
    if _on(vpn, ("enabled",), absent=False):
        return ()
    return _each("hubs_need_vpn", _lists(vpn))
