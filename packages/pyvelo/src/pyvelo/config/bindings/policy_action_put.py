"""Writes of a business policy rule's action: class, priority, routes and steering."""

from typing import Final

from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.policy_action_get import (
    BACKHAUL_CFG,
    EDGE_ROUTES,
    HUB_ENTRY,
    INTERNET_ROUTES,
    NSD_ROUTES,
    OVERLAY_DSCP,
    PRIORITIES,
    SCOPES,
    SERVICE_CLASSES,
    ActionParts,
    Place,
)
from pyvelo.config.bindings.policy_steering_put import route_actions, write_steering
from pyvelo.config.bindings.vpn_get import hub_services
from pyvelo.config.model.policy import Scope
from pyvelo.core.json import Json, is_dict

ROUTE_TYPE_OF: Final = {scope: stated for stated, scope in SCOPES.items()}
SERVICE_CLASS_OF: Final = {kind: stated for stated, kind in SERVICE_CLASSES.items()}
PRIORITY_OF: Final = {level: stated for stated, level in PRIORITIES.items()}
INTERNET_ROUTE_OF: Final = {route: stated for stated, route in INTERNET_ROUTES.items()}
EDGE_ROUTE_OF: Final = {route: stated for stated, route in EDGE_ROUTES.items()}
NSD_ROUTE_OF: Final = {route: stated for stated, route in NSD_ROUTES.items()}
DIRECT: Final = INTERNET_ROUTE_OF["direct"]


def _object(row: dict[str, Json], key: str) -> dict[str, Json]:
    found = row.get(key)
    if not is_dict(found):
        raise PutError(f"a rule action has no {key} object")
    return found


def _hub_entry(hub: str, place: Place, ctx: Desired) -> dict[str, Json]:
    edge = ctx.edge(hub)
    services = hub_services(place.wire, place.segment, edge.logical_id)
    if not services:
        raise PutError(f"hub {hub!r} has no hub service in {place.segment!r}")
    return {
        "edgeId": edge.id,
        "edgeLogicalId": edge.logical_id,
        "logicalId": services[0],
        "name": hub,
        **HUB_ENTRY,
    }


def _route_cfg(parts: ActionParts, place: Place, ctx: Desired) -> dict[str, Json]:
    if parts["routes"].internet != "backhaul":
        return {}
    hubs: list[Json] = [_hub_entry(hub, place, ctx) for hub in parts["backhaul_hubs"]]
    return {**BACKHAUL_CFG, "backhaulEdges": hubs}


def _write_routes(action: dict[str, Json], parts: ActionParts, cfg: Json) -> None:
    internet, edges, nsds = route_actions(action)
    routes = parts["routes"]
    was_direct = internet.get("routePolicy") == DIRECT
    internet["routePolicy"] = INTERNET_ROUTE_OF[routes.internet]
    edges["routePolicy"] = EDGE_ROUTE_OF[routes.edges]
    nsds["routePolicy"] = NSD_ROUTE_OF[routes.nsds]
    for route in (internet, edges, nsds):
        route["routeCfg"] = cfg if route is internet else {}
        if routes.internet == "direct":
            if route.get("linkOuterDscpTag") is not None:
                route["linkOuterDscpTag"] = None
        elif was_direct:
            route["linkOuterDscpTag"] = OVERLAY_DSCP


def write_action(
    action: dict[str, Json],
    scope: Scope | None,
    parts: ActionParts,
    place: Place,
    ctx: Desired,
) -> None:
    """Sets *parts*, and *scope* unless None, on *action*, a copy the caller owns."""
    if scope is not None:
        action["routeType"] = ROUTE_TYPE_OF[scope]
    qos = _object(action, "QoS")
    qos["type"] = SERVICE_CLASS_OF[parts["service_class"]]
    for scheduler in ("rxScheduler", "txScheduler"):
        _object(qos, scheduler)["priority"] = PRIORITY_OF[parts["priority"]]
    _write_routes(action, parts, _route_cfg(parts, place, ctx))
    action["allowConditionalBh"] = place.conditional and scope != "edge"
    write_steering(action, parts["steering"], parts["service_class"])
