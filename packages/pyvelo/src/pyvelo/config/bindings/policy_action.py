"""Reads of a business policy rule's action: class, priority, routes and steering."""

import re
from dataclasses import dataclass
from decimal import Decimal
from typing import Final, Literal, TypedDict

from pyvelo.config.bindings.base import Names, Read, Unrepresentable
from pyvelo.config.bindings.helpers import (
    as_object,
    built,
    expect,
    lacks,
    segment_refs,
    shown,
    typed,
    unknown_key,
)
from pyvelo.config.bindings.vpn import HUB_REF
from pyvelo.config.model.policy import DefaultRuleAction, Steering
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json, is_dict, is_list

type Scope = Literal["any", "internet", "edge"]

SCOPES: Final[dict[str, Scope]] = {
    "edge2Any": "any",
    "edge2Cloud": "internet",
    "edge2Edge": "edge",
}
SERVICE_CLASSES: Final = frozenset({"transactional", "bulk", "realtime"})
PRIORITIES: Final = frozenset({"high", "normal", "low"})
ROUTES: Final[dict[str, tuple[str, dict[str, str]]]] = {
    "edge2CloudRouteAction": (
        "internet",
        {"gateway": "multi-path", "direct": "direct", "backhaul": "backhaul"},
    ),
    "edge2EdgeRouteAction": ("edges", {"auto": "auto", "gateway": "multi-path"}),
    "edge2DataCenterRouteAction": (
        "nsds",
        {"auto": "auto", "gateway": "multi-path", "direct": "direct"},
    ),
}
LINK_POLICIES: Final = {
    "auto": "auto",
    "preferred": "preferred",
    "preferredCorrect": "error-correction",
    "fixed": "mandatory",
    "available": "available",
}
SERVICE_GROUPS: Final = {
    "ALL": None,
    "PUBLIC_WIRED": "public-wired",
    "PUBLIC_WIRELESS": "public-wireless",
    "PRIVATE_WIRED": "private-wired",
}
NSD_ROUTE_TYPE: Final = "edge2DataCenter"
STEERING_KEYS: Final = ("linkPolicy", "serviceGroup", "interface", "wanlink")
TYPICAL_SCHEDULER: Final[dict[str, Json]] = {
    "bandwidth": -1,
    "bandwidthCapPct": -1,
    "burst": -1,
    "latency": -1,
    "queueLen": -1,
}
NO_NAT: Final[dict[str, Json]] = {"destIp": "no", "sourceIp": "no"}
ACTION_FILLER: Final[dict[str, Json]] = {
    "routePolicy": "auto",
    "nat": NO_NAT,
    "natV6": NO_NAT,
    "userDisableConditionalBh": False,
    "natIpVersion": None,
}
NO_SLA: Final[dict[str, Json]] = {"jitterMs": "0", "latencyMs": "0", "lossPct": "0.0"}
OFF_LOSS: Final = ("0.0", "0")
SPELLINGS: Final = {
    "jitterMs": re.compile(r"[0-9]+"),
    "lossPct": re.compile(r"[0-9]+\.[0-9]{2}|0\.0|0"),
}
EXAMPLES: Final = {"jitterMs": '"15"', "lossPct": '"4.00"'}
TYPICAL_ROUTE: Final[dict[str, Json]] = {"linkInternalLogicalId": "auto"}
ROUTE_FILLER: Final[dict[str, Json]] = {
    "icmpLogicalId": None,
    "linkCosLogicalId": None,
    "linkInnerDscpTag": None,
    "subinterfaceId": -1,
    "wanLinkName": "",
    "vlanId": -1,
}
ROUTE_KEYS: Final = frozenset(
    {"routePolicy", "routeCfg", "linkOuterDscpTag", *STEERING_KEYS}
)
OVERLAY_DSCP: Final = "CS0"
BACKHAUL_CFG: Final[dict[str, Json]] = {
    "type": "edge",
    "backhaulEdgesAutoSelection": False,
    "bypassGateway": False,
}
HUB_ENTRY: Final[dict[str, Json]] = {"type": "edgeHub"}
HUB_ENTRY_KEYS: Final = frozenset({"edgeId", "name"})


class _HubEntry(TypedDict):
    edgeLogicalId: str
    logicalId: str


@dataclass(frozen=True)
class Place:
    """Where a rule sits: its profile and segment, and the segment's backhaul."""

    wire: ProfileWire
    segment: str
    conditional: bool


def action_keys(*extra: str) -> frozenset[str]:
    """The keys a rule action may have, with *extra*."""
    return frozenset({"QoS", "allowConditionalBh", *ROUTES, *ACTION_FILLER, *extra})


def _qos(label: str, qos: dict[str, Json]) -> Read[tuple[str, str]]:
    rx, tx = as_object(qos.get("rxScheduler")), as_object(qos.get("txScheduler"))
    if problem := (
        unknown_key(f"{label} QoS", qos, ("type", "rxScheduler", "txScheduler"))
        or unknown_key(f"{label} rxScheduler", rx, TYPICAL_SCHEDULER, ("priority",))
        or unknown_key(f"{label} txScheduler", tx, TYPICAL_SCHEDULER, ("priority",))
        or expect(f"{label} rxScheduler", rx, TYPICAL_SCHEDULER)
        or expect(f"{label} txScheduler", tx, TYPICAL_SCHEDULER)
    ):
        return problem
    service_class, priority = qos.get("type"), rx.get("priority")
    if not isinstance(service_class, str) or service_class not in SERVICE_CLASSES:
        return Unrepresentable(f"{label}: service class is {shown(service_class)}")
    if priority not in PRIORITIES or tx.get("priority") != priority:
        return Unrepresentable(
            f'{label}: priority is "{priority}" in and "{tx.get("priority")}" out'
        )
    return service_class, str(priority)


def _hubs(
    label: str, cfg: dict[str, Json], names: Names, place: Place
) -> Read[tuple[str, ...]]:
    entries = cfg.get("backhaulEdges")
    if problem := unknown_key(label, cfg, BACKHAUL_CFG, ("backhaulEdges",)) or expect(
        label, cfg, BACKHAUL_CFG
    ):
        return problem
    services = segment_refs(place.wire, HUB_REF, place.segment)
    found: list[str] = []
    for entry in entries if is_list(entries) else []:
        if not is_dict(entry):
            return Unrepresentable(f"{label}: a backhaul hub is not an object")
        if problem := (
            unknown_key(
                label, entry, HUB_ENTRY, HUB_ENTRY_KEYS, _HubEntry.__required_keys__
            )
            or lacks(label, entry, _HubEntry.__required_keys__)
            or expect(label, entry, HUB_ENTRY)
        ):
            return problem
        hub = typed(entry, _HubEntry)
        name = names.edges.get(hub["edgeLogicalId"])
        if name is None:
            return Unrepresentable(
                f"{label}: no edge has logicalId {hub['edgeLogicalId']!r}"
            )
        if not any(
            row.get("logicalId") == hub["logicalId"]
            and as_object(row.get("data")).get("logicalId") == hub["edgeLogicalId"]
            for row in services
        ):
            return Unrepresentable(
                f"{label}: hub {name!r} is not the profile's hub service"
            )
        found.append(name)
    return tuple(found)


def _route(
    label: str, key: str, action: dict[str, Json], names: Names, place: Place
) -> Read[tuple[str, tuple[str, ...]]]:
    route = as_object(action.get(key))
    at = f"{label} {key}"
    if problem := unknown_key(
        at, route, ROUTE_KEYS, TYPICAL_ROUTE, ROUTE_FILLER
    ) or expect(at, route, TYPICAL_ROUTE, ROUTE_FILLER):
        return problem
    stated = route.get("routePolicy")
    policy = ROUTES[key][1].get(stated) if isinstance(stated, str) else None
    if policy is None:
        return Unrepresentable(f"{at}: routePolicy is {shown(stated)}")
    cfg = as_object(route.get("routeCfg"))
    if policy == "backhaul":
        hubs = _hubs(f"{at} routeCfg", cfg, names, place)
        return hubs if isinstance(hubs, Unrepresentable) else (policy, hubs)
    return expect(at, route, {"routeCfg": {}}) or (policy, ())


def _dscp(label: str, action: dict[str, Json], internet: str) -> Unrepresentable | None:
    tags = {key: as_object(action.get(key)).get("linkOuterDscpTag") for key in ROUTES}
    if len(set(tags.values())) > 1:
        return Unrepresentable(
            f"{label}: the route actions' DSCP tags differ: {shown(tags)}"
        )
    tag = next(iter(tags.values()))
    if tag not in ((None,) if internet == "direct" else (None, OVERLAY_DSCP)):
        return Unrepresentable(f"{label}: linkOuterDscpTag is {shown(tag)}")
    return None


def _number[N: (int, Decimal)](
    label: str, key: str, value: Json, kind: type[N]
) -> Read[N]:
    if not isinstance(value, str) or not SPELLINGS[key].fullmatch(value):
        return Unrepresentable(
            f"{label} sla: {key} is {shown(value)}, not written as {EXAMPLES[key]}"
        )
    return kind(value)


def _no_thresholds(label: str, sla: Json) -> Unrepresentable | None:
    off = as_object(sla)
    if off.get("lossPct") in OFF_LOSS:
        off = {**off, "lossPct": NO_SLA["lossPct"]}
    return unknown_key(f"{label} sla", off, NO_SLA) or expect(
        f"{label} sla", off, NO_SLA
    )


def _target(label: str, action: dict[str, Json]) -> Read[dict[str, Json]]:
    copies = {
        key: [as_object(action.get(key)).get(k) for k in STEERING_KEYS]
        for key in ROUTES
    }
    first, *rest = copies.values()
    if any(copy != first for copy in rest):
        return Unrepresentable(
            f"{label}: the route actions steer differently: {shown(copies)}"
        )
    link_policy, group, interface, wanlink = first
    mode = LINK_POLICIES.get(link_policy) if isinstance(link_policy, str) else None
    if mode is None or not isinstance(group, str) or group not in SERVICE_GROUPS:
        return Unrepresentable(
            f"{label}: steering is {shown(link_policy)} to {shown(group)}"
        )
    if interface != wanlink or not isinstance(interface, str):
        return Unrepresentable(
            f"{label}: steering interface {shown(interface)}"
            f" is not wanlink {shown(wanlink)}"
        )
    port = None if interface == "auto" else interface
    return {"mode": mode, "transport_group": SERVICE_GROUPS[group], "port": port}


def _thresholds(label: str, sla: Json, service_class: str) -> Read[dict[str, object]]:
    thresholds = as_object(sla)
    if problem := unknown_key(f"{label} sla", thresholds, NO_SLA) or expect(
        f"{label} sla", thresholds, {"latencyMs": "0"}
    ):
        return problem
    loss = _number(label, "lossPct", thresholds.get("lossPct"), Decimal)
    if isinstance(loss, Unrepresentable):
        return loss
    jitter = _number(label, "jitterMs", thresholds.get("jitterMs"), int)
    if isinstance(jitter, Unrepresentable):
        return jitter
    realtime = service_class == "realtime"
    return {"loss_pct": loss, "jitter_ms": jitter if realtime or jitter else None}


def _steering(
    label: str, action: dict[str, Json], service_class: str
) -> Read[Steering]:
    target = _target(label, action)
    if isinstance(target, Unrepresentable):
        return target
    sla = action.get("sla")
    if target["mode"] == "error-correction" and sla is not None:
        thresholds = _thresholds(label, sla, service_class)
    else:
        thresholds = (sla is not None and _no_thresholds(label, sla)) or {}
    if isinstance(thresholds, Unrepresentable):
        return thresholds
    return built(label, lambda: Steering.model_validate({**target, **thresholds}))


def _routes(
    label: str, action: dict[str, Json], names: Names, place: Place
) -> Read[tuple[dict[str, str], tuple[str, ...]]]:
    found: dict[str, str] = {}
    hubs: tuple[str, ...] = ()
    for key, (field, _) in ROUTES.items():
        route = _route(label, key, action, names, place)
        if isinstance(route, Unrepresentable):
            return route
        found[field], more = route
        hubs += more
    return _dscp(label, action, found["internet"]) or (found, hubs)


def read_action(
    label: str, action: dict[str, Json], names: Names, place: Place
) -> Read[tuple[Scope, DefaultRuleAction]]:
    """A rule action's wire scope and its action, or why it cannot be read."""
    route_type = action.get("routeType")
    scope = SCOPES.get(route_type) if isinstance(route_type, str) else None
    if scope is None:
        return Unrepresentable(
            f"{label}: scope is a Non SD-WAN Destination"
            if route_type == NSD_ROUTE_TYPE
            else f"{label} action: routeType is {shown(route_type)}"
        )
    conditional = (
        {"allowConditionalBh": True} if place.conditional and scope != "edge" else {}
    )
    if problem := expect(f"{label} action", action, conditional, ACTION_FILLER):
        return problem
    qos = _qos(label, as_object(action.get("QoS")))
    if isinstance(qos, Unrepresentable):
        return qos
    routes = _routes(label, action, names, place)
    if isinstance(routes, Unrepresentable):
        return routes
    steering = _steering(label, action, qos[0])
    if isinstance(steering, Unrepresentable):
        return steering
    read = built(
        label,
        lambda: DefaultRuleAction.model_validate(
            {
                "service_class": qos[0],
                "priority": qos[1],
                "routes": routes[0],
                "backhaul_hubs": routes[1],
                "steering": steering,
            }
        ),
    )
    return read if isinstance(read, Unrepresentable) else (scope, read)
