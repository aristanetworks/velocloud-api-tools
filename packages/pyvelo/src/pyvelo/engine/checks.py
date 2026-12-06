import json
from collections.abc import Mapping
from typing import Final

from pyvelo.client.models.configuration.device_settings.families import (
    FAMILIES,
    also_stored,
    ports,
)
from pyvelo.engine.json import Json, is_dict, is_list

type _Hub = tuple[str, str]
type Broken = tuple[tuple[str, Mapping[str, Json]], ...]

_ZERO_ROUTE: Final = ("0.0.0.0", 32)  # noqa: S104 (a route, not a bind address)
_MULTIHOP_LEAST: Final = 2
_WIRELESS: Final = "WLAN"
_LAG: Final = "LAG"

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


def _held(value: Json, *steps: str) -> Json | None:
    found: Json = value
    for step in steps:
        if not is_dict(found):
            return None
        found = found.get(step)
    return found


def _whole(value: Json) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().removeprefix("-").isdecimal():
        try:
            return int(value)
        except ValueError:
            # Python can limit the number of digits accepted by int().
            return None
    return None


def zero_route_not_advertised(route: Json) -> Broken:
    zero = (_held(route, "cidrIp"), _whole(_held(route, "cidrPrefix"))) == _ZERO_ROUTE
    return (
        (("zero_route_not_advertised", {}),)
        if zero and _held(route, "advertise") is True
        else ()
    )


def access_port_one_vlan(port: Json) -> Broken:
    mode = _held(port, "portMode")
    vlans = _held(port, "vlanIds")
    if _held(port, "disabled") is True or mode not in (None, "access"):
        return ()
    if not is_list(vlans) or len(vlans) == 1:
        return ()
    return (("access_port_one_vlan", {"vlanIds": vlans}),)


def _ports(lan: Json) -> list[dict[str, Json]]:
    held = _held(lan, "interfaces")
    return [p for p in held if is_dict(p)] if is_list(held) else []


def _radius_users(root: Json) -> list[Json]:
    users: list[Json] = [
        p.get("name")
        for p in _ports(_held(root, "lan"))
        if p.get("disabled") is not True and p.get("securityMode") == "WPA2Enterprise"
    ]
    networks = _held(root, "lan", "networks")
    users.extend(
        n.get("vlanId")
        for n in (networks if is_list(networks) else [])
        if is_dict(n) and _held(n, "radiusAuthentication", "enabled") is True
    )
    routed = _held(root, "routedInterfaces")
    users.extend(
        r.get("name")
        for r in (routed if is_list(routed) else [])
        if is_dict(r)
        and r.get("disabled") is not True
        and _held(r, "radiusAuthentication", "enabled") is True
    )
    return users


def radius_needs_global_authentication(root: Json) -> Broken:
    segments = _held(root, "segments")
    found = next(
        (
            s
            for s in (segments if is_list(segments) else [])
            if _whole(_held(s, "segment", "segmentId")) == 0
        ),
        None,
    )
    authentication = _held(found, "authentication")
    if not is_dict(authentication) or "service" not in authentication:
        return ()
    if authentication["service"] not in (None, ""):
        return ()
    users = _radius_users(root)
    return (("radius_needs_global_authentication", {"users": users}),) if users else ()


def invalid_bgp_max_hop(value: Json) -> Broken:
    if _whole(value) is not None:
        return ()
    return (("invalid_bgp_max_hop", {"value": value}),)


def edge_direct_off_with_providers(edge_direct: Json) -> Broken:
    providers = _held(edge_direct, "providers")
    if _held(edge_direct, "enabled") is not False or not (
        is_list(providers) and providers
    ):
        return ()
    return (("edge_direct_off_with_providers", {}),)


def edge_direct_removed(stored: Json, end: Json) -> tuple[tuple[int, str, str], ...]:
    """Each NSD via edge a profile's *end* drops from a segment it ran in *stored*."""
    ended = {_segment_key(s): s for s in _items(_held(end, "segments"))}
    found: list[tuple[int, str, str]] = []
    for was in _items(_held(stored, "segments")):
        old = _held(was, "edgeDirect")
        now = ended.get(_segment_key(was))
        if _held(old, "enabled") is not True or now is None:
            continue
        kept = [
            _held(p, "logicalId") for p in _items(_held(now, "edgeDirect", "providers"))
        ]
        found.extend(
            (_segment_key(was), str(_held(now, "segment", "name")), str(logical))
            for p in _items(_held(old, "providers"))
            if (logical := _held(p, "logicalId")) not in kept
        )
    return tuple(found)


def _items(value: Json | None) -> list[Json]:
    return value if is_list(value) else []


def _segment_key(segment: Json) -> int:
    return _whole(_held(segment, "segment", "segmentId")) or 0


def multihop_with_local_ip(neighbour: Json) -> Broken:
    hops = _whole(_held(neighbour, "maxHop"))
    if not _held(neighbour, "localIP") or hops is None or hops >= _MULTIHOP_LEAST:
        return ()
    return (("multihop_with_local_ip", {"maxHop": hops}),)


def netflow_enabled_needs_collector(netflow: Json) -> Broken:
    collectors = _held(netflow, "collectors")
    if _held(netflow, "enabled") is not True or (is_list(collectors) and collectors):
        return ()
    return (("netflow_enabled_needs_collector", {}),)


def interconnect_needs_hub_and_no_dynamic(segment: Json) -> Broken:
    if _held(segment, "hubInterconnect", "enabled") is not True:
        return ()
    vpn = _held(segment, "vpn")
    hubs = _held(vpn, "edgeToEdgeHub", "enabled") is True
    dynamic = _held(vpn, "edgeToEdge") is True and _held(
        vpn, "edgeToEdgeDetail", "dynamic", "enabled"
    ) in (None, True)
    if hubs and not dynamic:
        return ()
    return (("interconnect_needs_hub_and_no_dynamic", {}),)


def _families(bgp_filter: Json) -> set[int]:
    rules = _held(bgp_filter, "rules")
    found: set[int] = set()
    for rule in rules if is_list(rules) else []:
        match = _held(rule, "match")
        value = _held(match, "value")
        if _held(match, "type") in ("PREFIX", "PREFIXV6") and isinstance(value, str):
            found.add(6 if ":" in value else 4)
    return found


def _named(neighbour: Json) -> list[str]:
    lists = (
        _held(neighbour, "inboundFilter", "ids"),
        _held(neighbour, "outboundFilter", "ids"),
        _held(neighbour, "defaultRouteFilterIds"),
    )
    return [
        i.lower() for ids in lists if is_list(ids) for i in ids if isinstance(i, str)
    ]


def bgp_filter_family(bgp: Json) -> Broken:
    filters = _held(bgp, "filters")
    families: dict[str, set[int]] = {}
    found: list[tuple[str, Mapping[str, Json]]] = []
    for held in filters if is_list(filters) else []:
        name, kinds = _held(held, "name"), _families(held)
        if isinstance(ident := _held(held, "id"), str):
            families[ident.lower()] = kinds
        if len(kinds) > 1:
            found.append(("bgp_filter_family", {"filter": name}))
    for family, steps in ((4, ("neighbors",)), (6, ("v6Detail", "neighbors"))):
        neighbours = _held(bgp, *steps)
        for neighbour in neighbours if is_list(neighbours) else []:
            other = sorted(
                i for i in _named(neighbour) if families.get(i, {family}) - {family}
            )
            if other:
                named: list[Json] = list(other)
                data: Mapping[str, Json] = {
                    "neighborIp": _held(neighbour, "neighborIp"),
                    "filters": named,
                }
                found.append(("bgp_filter_family", data))
    return tuple(found)


def models_block_known(models: Json) -> Broken:
    held = models if is_dict(models) else {}
    return tuple(
        ("models_block_known", {"block": key}) for key in held if key not in FAMILIES
    )


def _block_ports(block: Json) -> list[tuple[Json, Json]]:
    routed = _held(block, "routedInterfaces")
    found: list[tuple[Json, Json]] = [
        (r.get("name"), None) for r in (routed if is_list(routed) else []) if is_dict(r)
    ]
    found.extend((p.get("name"), p.get("type")) for p in _ports(_held(block, "lan")))
    return found


def _port_broken(name: Json, kind: Json, known: Mapping[str, str]) -> bool:
    if not isinstance(name, str):
        return True
    if name.startswith(_WIRELESS):
        return kind not in (None, "wireless")
    return name not in known or kind == "wireless"


def models_block_ports(models: Json) -> Broken:
    found: list[tuple[str, Mapping[str, Json]]] = []
    for key, block in (models if is_dict(models) else {}).items():
        if key not in FAMILIES:
            continue
        known = {p.name: p.type for p in ports(key)}
        known.update(dict.fromkeys(also_stored(key), "cell"))
        found.extend(
            ("models_block_ports", {"block": key, "port": name, "type": kind})
            for name, kind in _block_ports(block)
            if _port_broken(name, kind, known)
        )
    return tuple(found)


def _rows(value: Json, *steps: str) -> list[dict[str, Json]]:
    held = _held(value, *steps)
    return [r for r in held if is_dict(r)] if is_list(held) else []


def _is_lag(name: Json) -> bool:
    return isinstance(name, str) and name.rstrip("0123456789") == _LAG


def _names(rows: list[dict[str, Json]]) -> list[str]:
    return [n for r in rows if isinstance(n := r.get("name"), str)]


def lag_members(holder: Json) -> Broken:
    rows = _rows(holder, "routedInterfaces")
    ports = {n for n in _names(rows) if not _is_lag(n)}
    found: list[tuple[str, Mapping[str, Json]]] = []
    seen: set[str] = set()
    for lag in (r for r in rows if _is_lag(r.get("name"))):
        for name in _names(_rows(lag, "slaveInterfaces")):
            if name not in ports:
                found.append(("lag_member_not_a_port", {"name": name}))
            if name in seen:
                found.append(("lag_member_twice", {"name": name}))
            seen.add(name)
    return tuple(found)


def _enabled(rows: list[dict[str, Json]]) -> list[str]:
    return _names([r for r in rows if r.get("disabled") is not True])


def port_in_one_list(holder: Json) -> Broken:
    switched = set(_enabled(_ports(_held(holder, "lan"))))
    return tuple(
        ("port_in_two_lists", {"name": name})
        for name in _enabled(_rows(holder, "routedInterfaces"))
        if name in switched
    )
