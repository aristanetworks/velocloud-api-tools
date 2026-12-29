from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Final

from put_frame_rows import (
    Rows,
    segment_entries,
    segment_rows,
    without,
    without_in_segments,
)
from put_frames_firewall import (
    RULE_KEYS,
    object_rows,
    without_domains,
    without_prefixes,
)
from put_frames_ha import HA_KEYS, ha_rows, without_ha
from put_frames_lan import (
    EDGE_INTERFACE_KEYS,
    EDGE_VLAN_KEYS,
    PORT_KEYS,
    VLAN_KEYS,
    inherited_routed_rows,
    inherited_rows,
    inherited_vlan_rows,
    port_rows,
    routed_rows,
    vlan_rows,
    without_edge_ports,
    without_ports,
    without_routed,
    without_routed_or_vlans,
    without_vlans,
)
from put_frames_policy import DEFAULT_RULE_KEYS, POLICY_RULE_KEYS
from put_frames_routing import BGP_KEYS, bgp_rows
from put_frames_vpn import (
    CLOUD_SECURITY_KEYS,
    VPN_KEYS,
    segment_blocks,
    unlisted_hub,
)
from put_frames_wan import WAN_LINK_KEYS, link_rows, without_links
from pyvelo.core.json import Json, is_dict
from pyvelo.manage.bindings.backhaul_refs import BACKHAUL_REF
from pyvelo.manage.bindings.cloud_security_get import PROVIDER_REF
from pyvelo.manage.bindings.helpers import as_list, module_refs
from pyvelo.manage.bindings.rules_get import GROUP_REFS
from pyvelo.manage.bindings.vpn_get import HUB_REF
from pyvelo.manage.identity import Wire
from pyvelo.manage.ownership import Kind
from pyvelo.manage.snapshot import EdgeWire, ProfileWire

type Prunable = Callable[[dict[str, Json], dict[str, Json]], bool]


@dataclass(frozen=True)
class Frame:
    module: str
    rows: Callable[[dict[str, Json]], Rows]
    mapped: frozenset[str]
    rest: Callable[[dict[str, Json]], Json]
    refs: frozenset[str] = frozenset()
    pruned: Mapping[str, Prunable] = field(default_factory=dict[str, Prunable])


def kind_of(wire: Wire) -> Kind:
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


ABSENT: Final = "<absent>"
SLICED: Final = frozenset({"data", "refs"})
GENERATED_DATA: Final = ("vnfs", "zscaler")
GENERATED_REFS: Final = (
    "deviceSettings:vnfs:edge",
    "deviceSettings:css:site",
    "deviceSettings:zscaler:location",
)
PUT_FRAMES: Final[dict[tuple[str, str], Frame]] = {
    ("Profile", "vlans"): Frame("deviceSettings", vlan_rows, VLAN_KEYS, without_vlans),
    ("Profile", "models"): Frame("deviceSettings", port_rows, PORT_KEYS, without_ports),
    ("Profile", "vpn"): Frame(
        "deviceSettings",
        segment_blocks("vpn"),
        VPN_KEYS,
        without_in_segments("vpn"),
        pruned={HUB_REF: unlisted_hub},
    ),
    ("Profile", "cloud_security"): Frame(
        "deviceSettings",
        segment_blocks("css"),
        CLOUD_SECURITY_KEYS,
        without_in_segments("css"),
        frozenset({PROVIDER_REF}),
    ),
    ("Profile", "firewall"): Frame(
        "firewall",
        segment_rows("outbound"),
        RULE_KEYS,
        without_in_segments("outbound"),
        GROUP_REFS,
    ),
    ("Profile", "business_policy"): Frame(
        "QOS",
        segment_rows("rules"),
        POLICY_RULE_KEYS,
        without_in_segments("rules"),
        GROUP_REFS | {BACKHAUL_REF},
    ),
    ("Profile", "default_rules"): Frame(
        "QOS",
        segment_rows("defaults"),
        DEFAULT_RULE_KEYS,
        without_in_segments("defaults"),
        frozenset({BACKHAUL_REF}),
    ),
    ("Edge", "vlans"): Frame(
        "deviceSettings", vlan_rows, EDGE_VLAN_KEYS, without_vlans
    ),
    ("Edge", "interfaces"): Frame(
        "deviceSettings", routed_rows, EDGE_INTERFACE_KEYS, without_routed
    ),
    ("Edge", "lags"): Frame(
        "deviceSettings", inherited_routed_rows, frozenset(), without_edge_ports
    ),
    ("Edge", "overrides"): Frame(
        "deviceSettings", inherited_rows, frozenset(), without_routed_or_vlans
    ),
    ("Edge", "local_vlans"): Frame(
        "deviceSettings", inherited_vlan_rows, frozenset(), without_vlans
    ),
    ("Edge", "bgp"): Frame(
        "deviceSettings",
        bgp_rows,
        BGP_KEYS,
        without_in_segments("bgp", "routeMapsVersion"),
    ),
    ("Edge", "wan_links"): Frame("WAN", link_rows, WAN_LINK_KEYS, without_links),
    ("Edge", "high_availability"): Frame(
        "deviceSettings", ha_rows, HA_KEYS, without_ha
    ),
    ("AddressGroup", "prefixes"): Frame(
        "object", object_rows, frozenset(), without_prefixes
    ),
    ("AddressGroup", "domains"): Frame(
        "object", object_rows, frozenset(), without_domains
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


def _refs_kept(old: dict[str, Json], new: dict[str, Json]) -> bool:
    before, after = old.get("refs", ABSENT), new.get("refs", ABSENT)
    if before == after:
        return True
    if is_dict(after) and after:
        return True
    return after is None and is_dict(before) and bool(before)


def _rowless_refs(old: dict[str, Json], new: dict[str, Json]) -> list[str]:
    before, after = old.get("refs"), new.get("refs")
    return [
        ref
        for ref, value in (after.items() if is_dict(after) else ())
        if not module_refs(new, ref)
        and (not is_dict(before) or before.get(ref, ABSENT) != value)
    ]


def _unsliced(module: dict[str, Json]) -> dict[str, Json]:
    return {k: v for k, v in module.items() if k not in SLICED}


def _module_violations(frame: Frame, before: Wire, after: Wire) -> list[str]:
    old, new = modules_of(before), modules_of(after)
    problems = [
        f"module {name}"
        for name in sorted(old.keys() | new.keys())
        if name != frame.module and old.get(name) != new.get(name)
    ]
    source_before, source_after = old[frame.module], new[frame.module]
    if _unsliced(source_before) != _unsliced(source_after):
        problems.append(f"{frame.module}: keys outside data and refs")
    if not _refs_kept(source_before, source_after):
        problems.append(f"{frame.module}: refs absent, null or empty changed")
    problems += [
        f"{frame.module}: ref {ref} holds no rows"
        for ref in _rowless_refs(source_before, source_after)
    ]
    return problems


def _pruned_violations(frame: Frame, before: Wire, after: Wire) -> list[str]:
    old, new = modules_of(before)[frame.module], modules_of(after)[frame.module]
    problems: list[str] = []
    for ref, prunable in frame.pruned.items():
        rows = module_refs(old, ref)
        kept = [r for r in rows if not prunable(new, r)]
        if module_refs(new, ref) != kept:
            problems.append(f"{frame.module}: ref {ref} beyond its pruned rows")
        elif kept == rows and _refs(before, frame.module).get(ref) != _refs(
            after, frame.module
        ).get(ref):
            problems.append(f"{frame.module}: ref {ref} reshaped")
    return problems


def frame_violations(frame: Frame, before: Wire, after: Wire) -> list[str]:
    problems = _outside(before, after) + _module_violations(frame, before, after)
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
        if ref not in frame.refs | frame.pruned.keys()
        and refs_before.get(ref) != refs_after.get(ref)
    ]
    problems += _pruned_violations(frame, before, after)
    rows_before, rows_after = frame.rows(data_before), frame.rows(data_after)
    problems += [
        f"{frame.module}: unmapped keys of {key!r}"
        for key in rows_before.keys() & rows_after.keys()
        if without(rows_before[key], frame.mapped)
        != without(rows_after[key], frame.mapped)
    ]
    return problems


def generated(kind: str, wire: Wire, listing: Wire) -> dict[str, Json]:
    modules = modules_of(wire)
    found: dict[str, Json] = {}
    if "deviceSettings" in modules:
        data = data_of(wire, "deviceSettings")
        refs = modules["deviceSettings"].get("refs")
        found |= {name: data.get(name) for name in GENERATED_DATA}
        found["sites"] = [
            css.get("sites") if is_dict(css := s.get("css")) else None
            for s in segment_entries(data)
        ]
        found |= {r: refs.get(r) if is_dict(refs) else None for r in GENERATED_REFS}
        listed = modules_of(listing)["deviceSettings"]
        found[HUB_REF] = [
            r
            for r in module_refs(modules["deviceSettings"], HUB_REF)
            if not unlisted_hub(listed, r)
        ]
    if "QOS" in modules:
        frame = PUT_FRAMES.get((kind, "default_rules"))
        mapped = frame.mapped if frame else frozenset()
        found["defaults"] = [
            [without(d, mapped) for d in as_list(s.get("defaults")) if is_dict(d)]
            for s in segment_entries(data_of(wire, "QOS"))
        ]
    return found
