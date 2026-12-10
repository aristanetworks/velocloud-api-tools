import ipaddress
import json
from collections.abc import Iterator, Mapping
from typing import Final

from pyvelo.client.models.configuration.device_settings.families import (
    FAMILIES,
    also_stored,
    ports,
)
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.segment_ids import (
    SEGMENT_ID,
    UNBOUND,
    entry_segment,
    has_wan_overlay,
    interface_segment,
    is_secondary_ip,
    segment_of,
    subinterface_segment,
)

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
    why = (
        f"an access port runs in one VLAN, so with vlanIds {vlans} the VLAN lists "
        "would name the port on VLANs it does not run in; give the port one VLAN "
        "in its vlanIds, or set portMode to trunk to carry several; a move made "
        "with VLAN lists must also take it off its old VLAN's list"
    )
    return (("access_port_one_vlan", {"vlanIds": vlans, "why": why}),)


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
        (s for s in (segments if is_list(segments) else []) if entry_segment(s) == 0),
        None,
    )
    authentication = _held(found, "authentication")
    if not is_dict(authentication) or "service" not in authentication:
        return ()
    if authentication["service"] not in (None, ""):
        return ()
    users = _radius_users(root)
    return (("radius_needs_global_authentication", {"users": users}),) if users else ()


def invalid_bgp_neighbor_ip(value: Json) -> Broken:
    if _ip(value) is not None:
        return ()
    return (
        (
            "invalid_bgp_neighbor_ip",
            {
                "value": value,
                "expected": "a bare IPv4 or IPv6 address without a prefix",
            },
        ),
    )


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


def _neighbours(value: Json | None) -> list[Json]:
    return [n for n in (value if is_list(value) else [value]) if is_dict(n) and n]


def edge_direct_bgp_needs_segment_bgp(segment: Json) -> Broken:
    if _held(segment, "bgp") is not None:
        return ()
    sites = (
        _held(site, "data", tunnel, "bgpNeighbor")
        for provider in _items(_held(segment, "edgeDirect", "providers"))
        for site in _items(_held(provider, "sites"))
        for tunnel in ("primaryTunnel", "backupTunnel")
    )
    if not any(_neighbours(found) for found in sites):
        return ()
    why = (
        "an edge-direct BGP neighbour uses this segment's BGP filters, so the edge "
        "must override segment BGP first: state the segment's bgp on this edge"
    )
    return (("edge_direct_bgp_needs_segment_bgp", {"why": why}),)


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
    number = entry_segment(segment)
    return 0 if number is None else number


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


def dhcp_server_enabled_needs_pool(server: Json) -> Broken:
    if _held(server, "enabled") is not True or _held(server, "dhcpRelay", "servers"):
        return ()
    count = _held(server, "numDhcpAddr")
    if _held(server, "baseDhcpAddr") != "" and count not in (None, 0):
        return ()
    why = (
        "an interface's DHCP server would be turned on with no address pool;"
        " state baseDhcpAddr and numDhcpAddr, or dhcpRelay servers"
    )
    return (("dhcp_server_enabled_needs_pool", {"why": why}),)


def css_enabled_needs_provider(css: Json) -> Broken:
    provider = _held(css, "provider")
    logical = (
        provider.get("logicalId", provider.get("logical_id"))
        if is_dict(provider)
        else None
    )
    if _held(css, "enabled") is not True or (isinstance(logical, str) and logical):
        return ()
    why = "Select a provider before enabling cloud security service."
    return (("css_enabled_needs_provider", {"why": why}),)


def backhaul_edges_on_cloud_action_only(action: Json) -> Broken:
    edges = _held(action, "routeCfg", "backhaulEdges")
    if not is_list(edges) or not edges:
        return ()
    why = (
        "Backhaul hubs are chosen on the cloud route action only; state them under"
        " edge2CloudRouteAction. Here the VCO would ignore them."
    )
    return (("backhaul_edges_on_cloud_action_only", {"why": why}),)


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


_PORT_KINDS: Final = ("GE", "SFP")
_NOT_A_PORT_WHY: Final = (
    "a LAG bundles Ethernet ports only, so the bundle runs without this member; "
    "list GE or SFP ports"
)
_MEMBER_DISABLED_WHY: Final = (
    "a disabled port carries no traffic, so the bundle runs short; "
    "enable the port or drop it from the LAG"
)
_DISABLED_LAG_WHY: Final = (
    "a disabled LAG keeps no members, and the listed ports stay out of service; "
    "remove the members or enable the LAG"
)
_MEMBER_ADDRESSED_WHY: Final = (
    "a LAG member carries the bundle's traffic and the VCO ignores its own "
    "addressing and subinterfaces; address the LAG and add subinterfaces on the LAG"
)


def _member_addressed(row: dict[str, Json]) -> bool:
    return _addressing_type(row.get("addressing")) != "DHCP" or bool(
        _rows(row, "subinterfaces")
    )


def lag_members(holder: Json) -> Broken:
    rows = _rows(holder, "routedInterfaces")
    ports = {
        n: r for r in rows if not _is_lag(n := r.get("name")) and isinstance(n, str)
    }
    found: list[tuple[str, Mapping[str, Json]]] = []
    seen: set[str] = set()
    for lag in (r for r in rows if _is_lag(r.get("name"))):
        members = _names(_rows(lag, "slaveInterfaces"))
        if members and lag.get("disabled") is True:
            found.append(
                (
                    "disabled_lag_has_members",
                    {"lag": lag.get("name"), "why": _DISABLED_LAG_WHY},
                )
            )
        for name in members:
            kind = name.rstrip("0123456789")
            if name not in ports or kind not in _PORT_KINDS:
                data: dict[str, Json] = {
                    "name": name,
                    "kind": kind,
                    "why": _NOT_A_PORT_WHY,
                }
                found.append(("lag_member_not_a_port", data))
            elif lag.get("disabled") is not True:
                row = ports[name]
                if row.get("disabled") is True:
                    named: dict[str, Json] = {
                        "lag": lag.get("name"),
                        "name": name,
                        "why": _MEMBER_DISABLED_WHY,
                    }
                    found.append(("lag_member_disabled", named))
            if name in ports and _member_addressed(ports[name]):
                addressed: dict[str, Json] = {
                    "lag": lag.get("name"),
                    "name": name,
                    "why": _MEMBER_ADDRESSED_WHY,
                }
                found.append(("lag_member_addressed", addressed))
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


def subinterface_needs_segment(holder: Json) -> Broken:
    return tuple(
        (
            "subinterface_needs_segment",
            {
                "interface": parent,
                "subinterface": row.get("subinterfaceId"),
                "why": (
                    f"Subinterface {parent}:{row.get('subinterfaceId')} has segmentId"
                    " -1, which only a parent interface may have. Bind it to a segment."
                ),
            },
        )
        for interface in _rows(holder, "routedInterfaces")
        if isinstance(parent := interface.get("name"), str)
        for row in _rows(interface, "subinterfaces")
        if not is_secondary_ip(row) and segment_of(row, UNBOUND) is UNBOUND
    )


def secondary_ip_follows_parent(holder: Json) -> Broken:
    found: list[tuple[str, Mapping[str, Json]]] = []
    for interface in _rows(holder, "routedInterfaces"):
        parent = interface.get("name")
        folded = interface_segment(interface)
        for row in _rows(interface, "subinterfaces"):
            if (
                not is_secondary_ip(row)
                or SEGMENT_ID not in row
                or folded is None
                or segment_of(row) == folded
            ):
                continue
            number = row.get("subinterfaceId")
            why = (
                f"Subinterface {parent}:{number} is a secondary IP, so it takes its "
                f"parent's segment {folded}; it cannot be set."
            )
            found.append(
                (
                    "secondary_ip_follows_parent",
                    {
                        "interface": parent,
                        "subinterface": number,
                        "segment": row[SEGMENT_ID],
                        "parent_segment": folded,
                        "why": why,
                    },
                )
            )
    return tuple(found)


def ha_on_switched_access_port(settings: Json) -> Broken:
    ha = _at(settings, ("ha",))
    if not is_dict(ha) or ha.get("enabled") is not True:
        return ()
    name = ha.get("interface", "GE1")
    slaves = {
        member
        for row in _rows(settings, "routedInterfaces")
        for member in _names(_rows(row, "slaveInterfaces"))
    }
    if (
        isinstance(name, str)
        and name not in slaves
        and any(
            row.get("name") == name
            and row.get("type") == "wired"
            and row.get("portMode", "access") == "access"
            and row.get("disabled") is not True
            and row.get("slave") is not True
            for row in _rows(_at(settings, ("lan",)), "interfaces")
        )
    ):
        return ()
    why = f"HA cannot use {name}. Choose an enabled switched access port outside a LAG."
    return (("ha_on_switched_access_port", {"interface": name, "why": why}),)


def segment_edge_needs_wan_overlay(settings: Json) -> Broken:
    if not _rows(settings, "segments") or any(
        has_wan_overlay(row) for row in _rows(settings, "routedInterfaces")
    ):
        return ()
    why = "The edge has no operational WAN overlay. Enable it on a routed interface."
    return (("segment_edge_needs_wan_overlay", {"why": why}),)


def one_to_one_nat_needs_wan_overlay(settings: Json, firewall: Json) -> Broken:
    wan = {
        name
        for row in _rows(settings, "routedInterfaces")
        if has_wan_overlay(row) and isinstance(name := row.get("name"), str)
    }
    found: list[tuple[str, Mapping[str, Json]]] = []
    for key in ("inbound", "inboundV6"):
        for rule in _rows(firewall, key):
            action = rule.get("action")
            if not is_dict(action) or action.get("type") != "one_to_one_nat":
                continue
            name = action.get("interface")
            if isinstance(name, str) and name in wan:
                continue
            label = rule.get("name")
            why = (
                f"One-to-one NAT rule {label!r} cannot use {name}. Choose a routed "
                "interface with WAN overlay enabled or enable its WAN overlay."
            )
            found.append(
                (
                    "one_to_one_nat_needs_wan_overlay",
                    {"name": label, "interface": name, "list": key, "why": why},
                )
            )
    return tuple(found)


def _lan_networks(settings: Json) -> list[dict[str, Json]]:
    return _rows(settings, "lan", "networks")


def _interface_rows(
    settings: Json,
) -> Iterator[tuple[Json, dict[str, Json], int | None]]:
    for row in _rows(settings, "routedInterfaces"):
        if row.get("disabled") is True:
            continue
        name = row.get("name")
        yield name, row, interface_segment(row)
        for child in _rows(row, "subinterfaces"):
            number = child.get("subinterfaceId")
            yield f"{name}:{number}", child, subinterface_segment(row, child)
    for row in _lan_networks(settings):
        yield row.get("name"), row, interface_segment(row)
    loopbacks = _held(settings, "loopbackInterfaces")
    if is_dict(loopbacks):
        for key, row in loopbacks.items():
            if is_dict(row):
                yield key, row, interface_segment(row)


def _ip(value: Json) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not isinstance(value, str):
        return None
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def lan_management_needs_ipv4(management: Json) -> Broken:
    address = (
        management.get("cidrIp", management.get("cidr_ip"))
        if is_dict(management)
        else None
    )
    if isinstance(_ip(address), ipaddress.IPv4Address):
        return ()
    why = "Enter a valid IPv4 address for LAN management."
    return (("lan_management_needs_ipv4", {"address": address, "why": why}),)


def _addressing(row: dict[str, Json], *, v6: bool) -> dict[str, Json]:
    detail = row.get("v6Detail") if v6 else row
    if not is_dict(detail):
        return {}
    held = detail.get("addressing", detail)
    return held if is_dict(held) else {}


def _family_enabled(row: dict[str, Json], *, v6: bool) -> bool:
    return (
        row.get("disabled") is not True
        and row.get("disableV6" if v6 else "disableV4") is not True
    )


def _local_addresses(
    settings: Json,
) -> set[tuple[int, ipaddress.IPv4Address | ipaddress.IPv6Address]]:
    held: set[tuple[int, ipaddress.IPv4Address | ipaddress.IPv6Address]] = set()
    for _, row, number in _interface_rows(settings):
        if number is None:
            continue
        for v6 in (False, True):
            if not _family_enabled(row, v6=v6):
                continue
            addressing = _addressing(row, v6=v6)
            for key in ("cidrIp", "interfaceAddress"):
                address = _ip(addressing.get(key))
                if address is not None:
                    held.add((number, address))
    return held


def bfd_local_address_owned(settings: Json) -> Broken:
    held = _local_addresses(settings)
    found: list[tuple[str, Mapping[str, Json]]] = []
    for segment in _rows(settings, "segments"):
        number = entry_segment(segment)
        bfd = segment.get("bfd")
        if number is None or not is_dict(bfd) or bfd.get("enabled") is not True:
            continue
        for key in ("rules", "rulesV6"):
            for rule in _rows(bfd, key):
                local = rule.get("localAddress")
                address = _ip(local)
                if rule.get("multiHop") is True or (number, address) in held:
                    continue
                peer = rule.get("peerAddress")
                why = (
                    f"Single-hop BFD peer {peer} cannot use {local} "
                    f"in segment {number}. "
                    "Choose a local address assigned to an interface in that segment."
                )
                found.append(
                    (
                        "bfd_local_address_owned",
                        {
                            "segment": number,
                            "peer": peer,
                            "local_address": local,
                            "why": why,
                        },
                    )
                )
    return tuple(found)


def _network(
    addressing: Mapping[str, Json],
) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    ip = addressing.get("cidrIp") or addressing.get("interfaceAddress")
    prefix = addressing.get("cidrPrefix")
    if prefix in (None, ""):
        prefix = addressing.get("netmask")
    if (
        _ip(ip) is None
        or not isinstance(prefix, (int, str))
        or isinstance(prefix, bool)
    ):
        return None
    try:
        return ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    except ValueError:
        return None


def _lan_subnets(
    settings: Json,
) -> dict[int, list[ipaddress.IPv4Network | ipaddress.IPv6Network]]:
    networks: dict[int, list[ipaddress.IPv4Network | ipaddress.IPv6Network]] = {}
    for row in _lan_networks(settings):
        number = interface_segment(row)
        if number is None:
            continue
        for v6 in (False, True):
            if not _family_enabled(row, v6=v6) or (
                not v6 and not row.get("interfaces")
            ):
                continue
            addressing = [_addressing(row, v6=v6)]
            if not v6:
                addressing.extend(
                    _addressing(item, v6=False) for item in _rows(row, "secondaryIp")
                )
            for item in addressing:
                subnet = _network(item)
                if subnet is not None:
                    networks.setdefault(number, []).append(subnet)
    return networks


def static_route_interface_needed(settings: Json) -> Broken:
    networks = _lan_subnets(settings)
    found: list[tuple[str, Mapping[str, Json]]] = []
    for segment in _rows(settings, "segments"):
        number = entry_segment(segment)
        if number is None:
            continue
        routes = segment.get("routes")
        for key in ("static", "staticV6"):
            for route in _rows(routes, key):
                gateway = _ip(route.get("gateway"))
                if (
                    route.get("wanInterface")
                    or gateway is None
                    or any(gateway in network for network in networks.get(number, ()))
                ):
                    continue
                destination = route.get("destination")
                why = (
                    f"Gateway {gateway} for route {destination} is outside the LAN "
                    f"networks in segment {number}. Select an interface or use a "
                    "gateway in one of those networks."
                )
                found.append(
                    (
                        "static_route_interface_needed",
                        {
                            "segment": number,
                            "destination": destination,
                            "gateway": str(gateway),
                            "list": key,
                            "prefix": route.get("cidrPrefix"),
                            "why": why,
                        },
                    )
                )
    return tuple(found)


def ospf_area_known(settings: Json, profile: Json) -> Broken:
    areas: dict[tuple[int, bool], frozenset[str]] = {}
    for segment in _rows(profile if is_dict(profile) else settings, "segments"):
        entry = entry_segment(segment)
        if entry is None:
            continue
        for v6, path in ((False, ("ospf",)), (True, ("ospf", "v6Detail"))):
            areas[(entry, v6)] = frozenset(
                str(area["id"])
                for area in _rows(segment, *path, "areas")
                if "id" in area
            )
    found: list[tuple[str, Mapping[str, Json]]] = []
    for name, row, number in _interface_rows(settings):
        if number is None:
            continue
        for v6, path in ((False, ("ospf",)), (True, ("v6Detail", "ospf"))):
            ospf = _held(row, *path)
            if (
                not is_dict(ospf)
                or ospf.get("enabled") is not True
                or not _family_enabled(row, v6=v6)
            ):
                continue
            area = ospf.get("area")
            if is_list(area) and len(area) == 1:
                area = area[0]
            if isinstance(area, (str, int)) and str(area) in areas.get(
                (number, v6), ()
            ):
                continue
            why = (
                f"Interface {name} has segmentId -1, so it uses the global segment's "
                f"OSPF areas, and {area} is not one of them. "
                "Choose an area defined in the profile for the global segment."
                if segment_of(row) is UNBOUND and not is_secondary_ip(row)
                else f"Interface {name} uses an unknown OSPF area in segment {number}. "
                "Choose an area defined in the profile for that segment."
            )
            found.append(
                (
                    "ospf_area_known",
                    {
                        "segment": number,
                        "interface": name,
                        "area": area,
                        "ipv6": v6,
                        "why": why,
                    },
                )
            )
    return tuple(found)


def edge_nat_needs_profile_nat(settings: Json, profile: Json) -> Broken:
    if not is_dict(profile):
        return ()
    without = {
        number
        for segment in _rows(profile, "segments")
        if (number := entry_segment(segment)) is not None and "nat" not in segment
    }
    found: list[tuple[str, Mapping[str, Json]]] = []
    for segment in _rows(settings, "segments"):
        number = entry_segment(segment)
        nat = segment.get("nat")
        if (
            number not in without
            or not is_dict(nat)
            or not any(key in nat for key in ("rules", "dualRules", "lanSideNat"))
        ):
            continue
        why = (
            f"The edge's NAT rules in segment {number} will not run because the "
            "profile segment holds no NAT section. Give the profile segment an "
            "empty NAT section, as the VCO UI does."
        )
        found.append(("edge_nat_needs_profile_nat", {"segment": number, "why": why}))
    return tuple(found)


COPY_NOT_OVERRIDING: Final = (
    "the edge stores its own copy with the override off, so the VCO ignores it and "
    "runs the profile's value; the repair removes the copy, which changes nothing "
    "the Edge runs; to run the edge's own value, state it with override on"
)
ROUTER_ADVERTISEMENT_UNDER_STATIC: Final = (
    "router advertisement settings are not used while the interface's IPv6 "
    "addressing is STATIC, so they never run; the repair removes them; to use "
    "them, change the IPv6 addressing away from STATIC first"
)


def copy_not_overriding(value: Json) -> Broken:
    if not is_dict(value) or value.get("override") is not False:
        return ()
    return (("copy_not_overriding", {"why": COPY_NOT_OVERRIDING}),)


def router_advertisement_with_static_address(v6: Json) -> Broken:
    addressing = v6.get("addressing") if is_dict(v6) else None
    if not is_dict(addressing) or addressing.get("type") != "STATIC":
        return ()
    why = ROUTER_ADVERTISEMENT_UNDER_STATIC
    return (("router_advertisement_with_static_address", {"why": why}),)


_PD_PREFIX = 64
_PD_WHY = (
    "a prefix-delegated VLAN takes its addresses from the delegated prefix, and the "
    "UI always stores it with the DHCPv6 server off, prefix 64, no netmask and no "
    "fixed addresses, so any other form is one the VCO never gets from the UI; set "
    "dhcpServer.enabled false, cidrPrefix 64, netmask null and fixedIp []"
)


def prefix_delegated_form(network: Json) -> Broken:
    v6 = network.get("v6Detail") if is_dict(network) else None
    addressing = v6.get("addressing") if is_dict(v6) else None
    if (
        not is_dict(network)
        or network.get("disableV6", True) is not False
        or not is_dict(v6)
        or not is_dict(addressing)
        or addressing.get("type") != "DHCP_PD"
    ):
        return ()
    server = v6.get("dhcpServer")
    held = server if is_dict(server) else {}
    if (
        held.get("enabled", True) is False
        and held.get("fixedIp", []) == []
        and addressing.get("cidrPrefix", _PD_PREFIX) == _PD_PREFIX
        and addressing.get("netmask") is None
    ):
        return ()
    return (("prefix_delegated_form", {"why": _PD_WHY}),)


_BFD_WHY = (
    "the VCO runs interface OSPF BFD only on the global segment, and the UI turns it "
    "off elsewhere, so the setting would silently do nothing; turn enableBfd off or "
    "move the interface to the global segment"
)


def bfd_outside_global_segment(row: Json) -> Broken:
    ospf = row.get("ospf") if is_dict(row) else None
    if not is_dict(row) or not is_dict(ospf) or ospf.get("enableBfd") is not True:
        return ()
    if row.get("segmentId", -1) in (0, -1):
        return ()
    return (("bfd_outside_global_segment", {"why": _BFD_WHY}),)


_LAG_PPPOE_WHY: Final = (
    "the VCO runs a LAG on DHCP or STATIC addressing only, so a PPPoE LAG never "
    "comes up; address the LAG with DHCP or STATIC, or run PPPoE on a port outside "
    "the LAG"
)
_SUBINTERFACE_PPPOE_WHY: Final = (
    "the VCO addresses a subinterface by DHCP or STATIC only, so a PPPoE "
    "subinterface never comes up; use DHCP or STATIC, or PPPoE on the parent "
    "interface"
)
_SECONDARY_IP_WHY: Final = (
    "a secondary IP adds a fixed address to its parent interface, so any other "
    "addressing leaves the address unset; give it STATIC addressing with its address"
)
_CELL_WHY: Final = (
    "the modem hands the cellular interface its address, so a stated address or "
    "PPPoE never takes effect; leave the addressing DHCP"
)


_PROFILE_NTP_SOURCE_WHY: Final = (
    "a profile's NTP source interface is always Auto, because the interfaces it could "
    "name live on each edge; leave it Auto on the profile and set it on the edge"
)


def profile_ntp_source_auto(source: Json) -> Broken:
    if source in ("", None):
        return ()
    why = _PROFILE_NTP_SOURCE_WHY
    return (("profile_ntp_source_auto", {"value": source, "why": why}),)


def _addressing_type(addressing: Json) -> Json:
    return addressing.get("type", "DHCP") if is_dict(addressing) else "DHCP"


def lag_addressing_pppoe(addressing: Json) -> Broken:
    if _addressing_type(addressing) != "PPPOE":
        return ()
    return (("lag_addressing_pppoe", {"type": "PPPOE", "why": _LAG_PPPOE_WHY}),)


def subinterface_addressing_pppoe(addressing: Json) -> Broken:
    if _addressing_type(addressing) != "PPPOE":
        return ()
    why = _SUBINTERFACE_PPPOE_WHY
    return (("subinterface_addressing_pppoe", {"type": "PPPOE", "why": why}),)


def _secondary_ip_broken(row: Json) -> Broken:
    if not is_dict(row) or not is_secondary_ip(row):
        return ()
    kind = _addressing_type(row.get("addressing"))
    if kind == "STATIC":
        return ()
    data: dict[str, Json] = {
        "subinterface": row.get("subinterfaceId"),
        "type": kind,
        "why": _SECONDARY_IP_WHY,
    }
    return (("secondary_ip_static_only", data),)


def secondary_ip_static_only(row: Json) -> Broken:
    return _secondary_ip_broken(row) if is_dict(row) and "addressing" in row else ()


def secondary_ip_unaddressed(row: Json) -> Broken:
    return _secondary_ip_broken(row) if is_dict(row) and "addressing" not in row else ()


def cell_addressing_dhcp_only(addressing: Json) -> Broken:
    kind = _addressing_type(addressing)
    if kind == "DHCP":
        return ()
    return (("cell_addressing_dhcp_only", {"type": kind, "why": _CELL_WHY}),)
