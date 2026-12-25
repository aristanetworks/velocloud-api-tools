"""Writes of a business policy rule's steering onto its route actions."""

from typing import Final

from pyvelo.core.json import Json, is_dict
from pyvelo.manage.bindings.desired import PutError
from pyvelo.manage.bindings.helpers import as_object
from pyvelo.manage.bindings.policy_action_get import ROUTE_ACTIONS
from pyvelo.manage.bindings.policy_steering_get import (
    LINK_POLICIES,
    NO_SLA,
    NO_SUBINTERFACE,
    OFF_LOSS,
    SERVICE_GROUPS,
)
from pyvelo.manage.model.policy import ServiceClass, Steering

LINK_POLICY_OF: Final = {mode: stated for stated, mode in LINK_POLICIES.items()}
SERVICE_GROUP_OF: Final = {group: stated for stated, group in SERVICE_GROUPS.items()}


def route_actions(action: dict[str, Json]) -> list[dict[str, Json]]:
    """The route actions of *action*: to the internet, to edges, to NSDs."""
    found = [action.get(key) for key in ROUTE_ACTIONS]
    routes = [route for route in found if is_dict(route)]
    if len(routes) != len(ROUTE_ACTIONS):
        raise PutError("a rule action lacks a route action")
    return routes


def _thresholds_off(sla: Json) -> bool:
    found = as_object(sla)
    return found.get("lossPct") in OFF_LOSS and all(
        found.get(key) == NO_SLA[key] for key in ("jitterMs", "latencyMs")
    )


def write_steering(
    action: dict[str, Json], steering: Steering, service_class: ServiceClass
) -> None:
    """Sets *steering* on each route action of *action*, and its thresholds."""
    target = steering.port or "auto"
    for route in route_actions(action):
        route.update(
            linkPolicy=LINK_POLICY_OF[steering.mode],
            serviceGroup=SERVICE_GROUP_OF[steering.transport_group],
            interface=target,
            wanlink=target,
        )
        if steering.subinterface is not None:
            route["subinterfaceId"] = steering.subinterface
        elif "subinterfaceId" in route:
            route["subinterfaceId"] = NO_SUBINTERFACE
    if steering.loss_pct is not None:
        jitter = steering.jitter_ms if service_class == "realtime" else None
        action["sla"] = {
            **NO_SLA,
            "lossPct": f"{steering.loss_pct:.2f}",
            "jitterMs": str(jitter or 0),
        }
    elif action.get("sla") is not None and not _thresholds_off(action["sla"]):
        action["sla"] = dict(NO_SLA)
