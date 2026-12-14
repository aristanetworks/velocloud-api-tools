"""Reads of a business policy rule's action: class, priority, routes and steering."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, TypedDict

from pyvelo.config.bindings.base import Names, Read, Unrepresentable
from pyvelo.config.bindings.helpers import (
    as_list,
    as_object,
    expect,
    read_each,
    segment_refs,
    typed,
    unknown_key,
)
from pyvelo.config.bindings.policy_steering import STEERING_KEYS, read_steering
from pyvelo.config.bindings.vpn import HUB_REF
from pyvelo.config.flatten import render_value
from pyvelo.config.model.policy import (
    EdgeRoute,
    InternetRoute,
    NsdRoute,
    PolicyRoutes,
    Priority,
    Scope,
    ServiceClass,
    Steering,
)
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json, is_dict

SCOPES: Final[dict[str, Scope]] = {
    "edge2Any": "any",
    "edge2Cloud": "internet",
    "edge2Edge": "edge",
}
SERVICE_CLASSES: Final[dict[str, ServiceClass]] = {
    "transactional": "transactional",
    "bulk": "bulk",
    "realtime": "realtime",
}
PRIORITIES: Final[dict[str, Priority]] = {
    "high": "high",
    "normal": "normal",
    "low": "low",
}
INTERNET_ROUTES: Final[dict[str, InternetRoute]] = {
    "gateway": "multi-path",
    "direct": "direct",
    "backhaul": "backhaul",
}
EDGE_ROUTES: Final[dict[str, EdgeRoute]] = {"auto": "auto", "gateway": "multi-path"}
NSD_ROUTES: Final[dict[str, NsdRoute]] = {
    "auto": "auto",
    "gateway": "multi-path",
    "direct": "direct",
}
ROUTE_ACTIONS: Final = (
    "edge2CloudRouteAction",
    "edge2EdgeRouteAction",
    "edge2DataCenterRouteAction",
)
NSD_ROUTE_TYPE: Final = "edge2DataCenter"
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
HUB_ENTRY_KEYS: Final = frozenset({"edgeId", "edgeLogicalId", "logicalId", "name"})


class _HubEntry(TypedDict):
    edgeLogicalId: str
    logicalId: str


class ActionParts(TypedDict):
    """A rule action's fields as read from the wire, its scope aside."""

    priority: Priority
    service_class: ServiceClass
    routes: PolicyRoutes
    backhaul_hubs: tuple[str, ...]
    steering: Steering


@dataclass(frozen=True)
class Place:
    """Where a rule sits: its profile and segment, and the segment's backhaul."""

    wire: ProfileWire
    segment: str
    conditional: bool


def action_keys(*extra: str) -> frozenset[str]:
    """The keys a rule action may have, with *extra*."""
    return frozenset(
        {"QoS", "allowConditionalBh", *ROUTE_ACTIONS, *ACTION_FILLER, *extra}
    )


def _qos(label: str, qos: dict[str, Json]) -> Read[tuple[ServiceClass, Priority]]:
    rx, tx = as_object(qos.get("rxScheduler")), as_object(qos.get("txScheduler"))
    if problem := (
        unknown_key(f"{label} QoS", qos, ("type", "rxScheduler", "txScheduler"))
        or unknown_key(f"{label} rxScheduler", rx, TYPICAL_SCHEDULER, ("priority",))
        or unknown_key(f"{label} txScheduler", tx, TYPICAL_SCHEDULER, ("priority",))
        or expect(f"{label} rxScheduler", rx, TYPICAL_SCHEDULER)
        or expect(f"{label} txScheduler", tx, TYPICAL_SCHEDULER)
    ):
        return problem
    stated, priority = qos.get("type"), rx.get("priority")
    service_class = SERVICE_CLASSES.get(stated) if isinstance(stated, str) else None
    if service_class is None:
        return Unrepresentable(f"{label}: service class is {render_value(stated)}")
    level = PRIORITIES.get(priority) if isinstance(priority, str) else None
    if level is None or tx.get("priority") != priority:
        return Unrepresentable(
            f'{label}: priority is "{priority}" in and "{tx.get("priority")}" out'
        )
    return service_class, level


def _hub(
    label: str, entry: Json, names: Names, services: list[dict[str, Json]]
) -> Read[str]:
    if not is_dict(entry):
        return Unrepresentable(f"{label}: a backhaul hub is not an object")
    hub = unknown_key(label, entry, HUB_ENTRY, HUB_ENTRY_KEYS) or typed(
        label, entry, _HubEntry
    )
    if isinstance(hub, Unrepresentable):
        return hub
    if problem := expect(label, entry, HUB_ENTRY):
        return problem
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
    return name


def _hubs(
    label: str, cfg: dict[str, Json], names: Names, place: Place
) -> Read[tuple[str, ...]]:
    entries = cfg.get("backhaulEdges")
    if problem := unknown_key(label, cfg, BACKHAUL_CFG, ("backhaulEdges",)) or expect(
        label, cfg, BACKHAUL_CFG
    ):
        return problem
    services = segment_refs(place.wire, HUB_REF, place.segment)
    return read_each(
        as_list(entries),
        lambda entry: _hub(label, entry, names, services),
    )


def _route[R: str](  # noqa: PLR0913, PLR0917 (a route action with its table)
    label: str,
    key: str,
    policies: Mapping[str, R],
    action: dict[str, Json],
    names: Names,
    place: Place,
) -> Read[tuple[R, tuple[str, ...]]]:
    route = as_object(action.get(key))
    at = f"{label} {key}"
    if problem := unknown_key(
        at, route, ROUTE_KEYS, TYPICAL_ROUTE, ROUTE_FILLER
    ) or expect(at, route, TYPICAL_ROUTE, ROUTE_FILLER):
        return problem
    stated = route.get("routePolicy")
    policy = policies.get(stated) if isinstance(stated, str) else None
    if policy is None:
        return Unrepresentable(f"{at}: routePolicy is {render_value(stated)}")
    cfg = as_object(route.get("routeCfg"))
    hubs = (
        _hubs(f"{at} routeCfg", cfg, names, place)
        if policy == "backhaul"
        else expect(at, route, {"routeCfg": {}}) or ()
    )
    return hubs if isinstance(hubs, Unrepresentable) else (policy, hubs)


def _dscp(label: str, action: dict[str, Json], internet: str) -> Unrepresentable | None:
    tags = {
        key: as_object(action.get(key)).get("linkOuterDscpTag") for key in ROUTE_ACTIONS
    }
    first, *rest = tags.values()
    if any(tag != first for tag in rest):
        return Unrepresentable(
            f"{label}: the route actions' DSCP tags differ: {render_value(tags)}"
        )
    tag = first
    if tag not in ((None,) if internet == "direct" else (None, OVERLAY_DSCP)):
        return Unrepresentable(f"{label}: linkOuterDscpTag is {render_value(tag)}")
    return None


def _routes(
    label: str, action: dict[str, Json], names: Names, place: Place
) -> Read[tuple[PolicyRoutes, tuple[str, ...]]]:
    internet_key, edges_key, nsds_key = ROUTE_ACTIONS
    internet = _route(label, internet_key, INTERNET_ROUTES, action, names, place)
    if isinstance(internet, Unrepresentable):
        return internet
    edges = _route(label, edges_key, EDGE_ROUTES, action, names, place)
    if isinstance(edges, Unrepresentable):
        return edges
    nsds = _route(label, nsds_key, NSD_ROUTES, action, names, place)
    if isinstance(nsds, Unrepresentable):
        return nsds
    routes = PolicyRoutes(internet=internet[0], edges=edges[0], nsds=nsds[0])
    hubs = internet[1] + edges[1] + nsds[1]
    return _dscp(label, action, routes.internet) or (routes, hubs)


def read_action(
    label: str, action: dict[str, Json], names: Names, place: Place
) -> Read[tuple[Scope, ActionParts]]:
    """A rule action's wire scope and its parts, or why it cannot be read."""
    route_type = action.get("routeType")
    scope = SCOPES.get(route_type) if isinstance(route_type, str) else None
    if scope is None:
        return Unrepresentable(
            f"{label}: scope is a Non SD-WAN Destination"
            if route_type == NSD_ROUTE_TYPE
            else f"{label} action: routeType is {render_value(route_type)}"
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
    service_class, priority = qos
    steering = read_steering(label, action, service_class, ROUTE_ACTIONS)
    if isinstance(steering, Unrepresentable):
        return steering
    return scope, ActionParts(
        priority=priority,
        service_class=service_class,
        routes=routes[0],
        backhaul_hubs=routes[1],
        steering=steering,
    )
