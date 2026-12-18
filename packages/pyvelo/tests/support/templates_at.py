from typing import Final

from lab_stages import snapshot
from pyvelo.core.json import Json, copy_json, is_dict, is_list
from pyvelo.wire import TemplateName

REDACTED: Final = "<redacted>"
GLOBAL: Final = "segment.name=Global Segment"
HUB_BGP: Final = ("05-hub-edge-ge4-bgp", "ut1-hub-1", "deviceSettings")
BGP: Final = ("segments", GLOBAL, "bgp")

TEMPLATES: Final[dict[TemplateName, tuple[str, str, str, tuple[str | int, ...]]]] = {
    "per_edge_vlan_row": (
        "10-vlans",
        "ut1-spoke",
        "deviceSettings",
        ("lan", "networks", "name=corp"),
    ),
    "shared_vlan_row": (
        "10-vlans",
        "ut1-spoke",
        "deviceSettings",
        ("lan", "networks", "name=voice"),
    ),
    "switched_port_edge6X0": (
        "02-hub-profile-created",
        "ut1-hub",
        "deviceSettings",
        ("models", "edge6X0", "lan", "interfaces", "name=GE1"),
    ),
    "routed_wan_port_edge6X0": (
        "03-hub-ge4-routed",
        "ut1-hub",
        "deviceSettings",
        ("models", "edge6X0", "routedInterfaces", "name=GE1"),
    ),
    "routed_lan_port_edge6X0": (
        "03-hub-ge4-routed",
        "ut1-hub",
        "deviceSettings",
        ("models", "edge6X0", "routedInterfaces", "name=GE4"),
    ),
    "edge_routed_first_address": (*HUB_BGP, ("routedInterfaces", "name=GE4")),
    "bgp_block": (*HUB_BGP, BGP),
    "bgp_neighbor": (*HUB_BGP, (*BGP, "neighbors", 0)),
    "bgp_filter": (*HUB_BGP, (*BGP, "filters", 0)),
    "css_block": (
        "15-css-profile",
        "ut1-spoke",
        "deviceSettings",
        ("segments", GLOBAL, "css"),
    ),
    "firewall_rule": (
        "16-rules",
        "ut1-spoke",
        "firewall",
        ("segments", GLOBAL, "outbound", "name=block-x"),
    ),
    "business_policy_rule": (
        "16-rules",
        "ut1-spoke",
        "QOS",
        ("segments", GLOBAL, "rules", "name=critical-app"),
    ),
    "default_rule_action": (
        "30-default-rules-saved",
        "ut1-spoke",
        "QOS",
        ("segments", GLOBAL, "defaults", "name=Default-Any-Other", "action"),
    ),
    "address_group_entry": (
        "01-address-group",
        "ut1-dc-servers",
        "object",
        ("data", 0),
    ),
    "firewall_settings": ("16-rules", "ut1-spoke", "firewall", ()),
}
KEPT: Final[dict[str, tuple[tuple[str, ...], ...]]] = {
    "edge_routed_first_address": (("dhcpServer",), ("v6Detail", "dhcpServer")),
}
DROPPED: Final[dict[str, frozenset[str]]] = {
    "firewall_settings": frozenset({"segments", "inbound", "inboundV6"}),
}
NO_PASSPHRASE: Final[dict[tuple[str, ...], Json]] = {("ospf", "authPassphrase"): ""}
SET: Final[dict[str, dict[tuple[str, ...], Json]]] = {
    "firewall_settings": {("stateful_firewall_enabled",): True},
    "shared_vlan_row": {("advertise",): True},
    "routed_wan_port_edge6X0": NO_PASSPHRASE,
    "routed_lan_port_edge6X0": NO_PASSPHRASE,
}


def _at(value: Json, keys: list[str]) -> Json:
    for key in keys:
        assert is_dict(value)
        value = value.get(key)
    return value


def _step(value: Json, step: str | int) -> Json:
    if isinstance(step, int):
        assert is_list(value)
        return value[step]
    if "=" in step:
        path, wanted = step.split("=", 1)
        assert is_list(value)
        (found,) = [item for item in value if _at(item, path.split(".")) == wanted]
        return found
    assert is_dict(value)
    return value[step]


def unredacted(value: Json) -> Json:
    if is_dict(value):
        return {k: unredacted(v) for k, v in value.items() if v != REDACTED}
    if is_list(value):
        return [unredacted(item) for item in value]
    return value


def root(stage: str, resource: str, module: str) -> Json:
    found = snapshot(stage)
    if module == "object":
        return found.address_groups[resource]
    wire = found.profiles.get(resource) or found.edges[resource]
    return wire.modules[module]["data"]


def _kept(item: Json, paths: tuple[tuple[str, ...], ...]) -> dict[str, Json]:
    kept: dict[str, Json] = {}
    for path in paths:
        *parents, last = path
        place = kept
        for key in parents:
            child = place.setdefault(key, {})
            assert is_dict(child)
            place = child
        place[last] = _at(item, list(path))
    return kept


def _set(item: dict[str, Json], values: dict[tuple[str, ...], Json]) -> None:
    for path, value in values.items():
        *parents, last = path
        place: Json = item
        for key in parents:
            place = place.get(key) if is_dict(place) else None
        assert is_dict(place)
        place[last] = value


def captured(name: TemplateName) -> Json:
    stage, resource, module, path = TEMPLATES[name]
    item = root(stage, resource, module)
    for step in path:
        item = _step(item, step)
    item = copy_json(item)
    if name in KEPT:
        item = _kept(item, KEPT[name])
    if is_dict(item):
        dropped = DROPPED.get(name, frozenset())
        item = {k: v for k, v in item.items() if k not in dropped}
        _set(item, SET.get(name, {}))
    return unredacted(item)


def key_paths(value: Json, prefix: str = "") -> set[str]:
    if is_dict(value):
        return {
            path
            for key, item in value.items()
            for path in {f"{prefix}{key}"} | key_paths(item, f"{prefix}{key}.")
        }
    if is_list(value):
        return {path for item in value for path in key_paths(item, f"{prefix}[].")}
    return set()
