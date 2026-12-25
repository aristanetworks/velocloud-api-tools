"""Reads of a business policy rule's steering: link policy, target and thresholds."""

import re
from dataclasses import dataclass
from decimal import Decimal
from typing import Final

from pyvelo.core.json import Json, whole
from pyvelo.manage.bindings.base import Read, Unrepresentable
from pyvelo.manage.bindings.helpers import as_object, built, expect, unknown_key
from pyvelo.manage.flatten import render_value
from pyvelo.manage.model.policy import (
    ServiceClass,
    Steering,
    SteeringMode,
    TransportGroup,
)

LINK_POLICIES: Final[dict[str, SteeringMode]] = {
    "auto": "auto",
    "preferred": "preferred",
    "preferredCorrect": "error-correction",
    "fixed": "mandatory",
    "available": "available",
}
SERVICE_GROUPS: Final[dict[str, TransportGroup | None]] = {
    "ALL": None,
    "PUBLIC_WIRED": "public-wired",
    "PUBLIC_WIRELESS": "public-wireless",
    "PRIVATE_WIRED": "private-wired",
}
NO_SUBINTERFACE: Final = -1
STEERING_KEYS: Final = (
    "linkPolicy",
    "serviceGroup",
    "interface",
    "wanlink",
    "subinterfaceId",
)
IF_ABSENT: Final[dict[str, Json]] = {"subinterfaceId": NO_SUBINTERFACE}
NO_SLA: Final[dict[str, Json]] = {"jitterMs": "0", "latencyMs": "0", "lossPct": "0.0"}
OFF_LOSS: Final = ("0.0", "0")
SPELLINGS: Final = {
    "jitterMs": re.compile(r"0|[1-9][0-9]*"),
    "lossPct": re.compile(r"[0-9]+\.[0-9]{2}|0\.0|0"),
}
EXAMPLES: Final = {"jitterMs": '"15"', "lossPct": '"4.00"'}


@dataclass(frozen=True)
class _Target:
    mode: SteeringMode
    transport_group: TransportGroup | None
    port: str | None
    subinterface: int | None


@dataclass(frozen=True)
class _Thresholds:
    loss_pct: Decimal | None = None
    jitter_ms: int | None = None


def _number[N: (int, Decimal)](
    label: str, key: str, value: Json, kind: type[N]
) -> Read[N]:
    if not isinstance(value, str) or not SPELLINGS[key].fullmatch(value):
        return Unrepresentable(
            f"{label} sla: {key} is {render_value(value)},"
            f" not written as {EXAMPLES[key]}"
        )
    return kind(value)


def _no_thresholds(label: str, sla: Json) -> Unrepresentable | None:
    off = as_object(sla)
    if off.get("lossPct") in OFF_LOSS:
        off = {**off, "lossPct": NO_SLA["lossPct"]}
    return unknown_key(f"{label} sla", off, NO_SLA) or expect(
        f"{label} sla", off, NO_SLA
    )


def _target(
    label: str, action: dict[str, Json], routes: tuple[str, ...]
) -> Read[_Target]:
    copies = {
        key: [
            as_object(action.get(key)).get(k, IF_ABSENT.get(k)) for k in STEERING_KEYS
        ]
        for key in routes
    }
    first, *rest = copies.values()
    if any(copy != first for copy in rest):
        return Unrepresentable(
            f"{label}: the route actions steer differently:"
            f" {render_value(dict[str, Json](copies))}"
        )
    link_policy, group, interface, wanlink, stated = first
    mode = LINK_POLICIES.get(link_policy) if isinstance(link_policy, str) else None
    if mode is None or not isinstance(group, str) or group not in SERVICE_GROUPS:
        return Unrepresentable(
            f"{label}: steering is {render_value(link_policy)} to {render_value(group)}"
        )
    if interface != wanlink or not isinstance(interface, str):
        return Unrepresentable(
            f"{label}: steering interface {render_value(interface)}"
            f" is not wanlink {render_value(wanlink)}"
        )
    number = whole(stated)
    if number is None:
        return Unrepresentable(f"{label}: subinterfaceId is {render_value(stated)}")
    port = None if interface == "auto" else interface
    subinterface = None if number == NO_SUBINTERFACE else number
    return _Target(mode, SERVICE_GROUPS[group], port, subinterface)


def _thresholds(
    label: str, sla: Json, service_class: ServiceClass
) -> Read[_Thresholds]:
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
    return _Thresholds(loss, jitter if realtime or jitter else None)


def read_steering(
    label: str,
    action: dict[str, Json],
    service_class: ServiceClass,
    routes: tuple[str, ...],
) -> Read[Steering]:
    """The steering a rule's route actions state, or why it cannot be read."""
    target = _target(label, action, routes)
    if isinstance(target, Unrepresentable):
        return target
    sla = action.get("sla")
    if target.mode == "error-correction" and sla is not None:
        thresholds = _thresholds(label, sla, service_class)
    else:
        thresholds = (sla is not None and _no_thresholds(label, sla)) or _Thresholds()
    if isinstance(thresholds, Unrepresentable):
        return thresholds
    return built(
        label,
        lambda: Steering(
            mode=target.mode,
            transport_group=target.transport_group,
            port=target.port,
            subinterface=target.subinterface,
            loss_pct=thresholds.loss_pct,
            jitter_ms=thresholds.jitter_ms,
        ),
    )
