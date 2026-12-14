"""Reads of a profile's business policy rules per segment; not its fixed defaults."""

from dataclasses import dataclass
from typing import Final, Literal, override

from pyvelo.config.bindings.base import (
    Names,
    ProfileSegmentBinding,
    Read,
    Unrepresentable,
)
from pyvelo.config.bindings.helpers import (
    as_object,
    built,
    expect,
    per_segment,
    unknown_key,
)
from pyvelo.config.bindings.rules import (
    DESTINATION_KEYS,
    RULE_KEYS,
    TYPICAL_MATCH,
    TYPICAL_MATCH_IF_PRESENT,
    read_rules,
    rule_destination,
)
from pyvelo.config.model.profile import BusinessPolicyRule, PolicyAction, PolicyMatch
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json, is_list

TYPICAL_POLICY_MATCH_IF_PRESENT: Final[dict[str, Json]] = {
    **TYPICAL_MATCH_IF_PRESENT,
    "dip_prenat_enabled": 0,
    "dip_prenat_enabledV6": 0,
    "sip_prenat_enabled": 0,
    "sip_prenat_enabledV6": 0,
}
SERVICE_CLASS: Final = "transactional"
PRIORITIES: Final[dict[str, Literal["high", "normal", "low"]]] = {
    "high": "high",
    "normal": "normal",
    "low": "low",
}
TYPICAL_SCHEDULER: Final[dict[str, Json]] = {
    "bandwidth": -1,
    "bandwidthCapPct": -1,
    "burst": -1,
    "latency": -1,
    "queueLen": -1,
}
TYPICAL_ACTION: Final[dict[str, Json]] = {
    "edgeToEdgeEncryption": True,
    "routeType": "edge2Any",
}
TYPICAL_ACTION_IF_PRESENT: Final[dict[str, Json]] = {
    "nat": {"destIp": "no", "sourceIp": "no"},
    "natIpVersion": None,
    "natV6": {"destIp": "no", "sourceIp": "no"},
    "routePolicy": "auto",
    "sla": {"jitterMs": "0", "latencyMs": "0", "lossPct": "0.0"},
}
TYPICAL_ROUTE: Final[dict[str, Json]] = {
    "interface": "auto",
    "linkInternalLogicalId": "auto",
    "linkPolicy": "auto",
    "routeCfg": {},
    "serviceGroup": "ALL",
    "vlanId": -1,
    "wanlink": "auto",
}
TYPICAL_ROUTE_IF_PRESENT: Final[dict[str, Json]] = {
    "icmpLogicalId": None,
    "linkCosLogicalId": None,
    "linkInnerDscpTag": None,
    "linkOuterDscpTag": "CS0",
    "subinterfaceId": -1,
    "wanLinkName": "",
}
ROUTE_POLICIES: Final = {
    "edge2CloudRouteAction": "gateway",
    "edge2DataCenterRouteAction": "auto",
    "edge2EdgeRouteAction": "auto",
}
NOT_OPTED_OUT: Final[dict[str, Json]] = {"userDisableConditionalBh": False}
QOS_KEYS: Final = frozenset({"type", "rxScheduler", "txScheduler"})


def _backhaul(
    label: str, action: dict[str, Json], *, conditional: bool
) -> Unrepresentable | None:
    if conditional:
        return expect(label, action, {"allowConditionalBh": True}, NOT_OPTED_OUT)
    return expect(label, action, {}, {"allowConditionalBh": False, **NOT_OPTED_OUT})


def _action(
    label: str, action: dict[str, Json], *, conditional: bool
) -> Read[PolicyAction]:
    qos = as_object(action.get("QoS"))
    rx, tx = as_object(qos.get("rxScheduler")), as_object(qos.get("txScheduler"))
    if problem := (
        unknown_key(
            f"{label} action",
            action,
            ("QoS", "allowConditionalBh", *ROUTE_POLICIES, *NOT_OPTED_OUT),
            TYPICAL_ACTION,
            TYPICAL_ACTION_IF_PRESENT,
        )
        or unknown_key(f"{label} QoS", qos, QOS_KEYS)
        or unknown_key(f"{label} rxScheduler", rx, TYPICAL_SCHEDULER, ("priority",))
        or unknown_key(f"{label} txScheduler", tx, TYPICAL_SCHEDULER, ("priority",))
        or _backhaul(f"{label} action", action, conditional=conditional)
    ):
        return problem
    if (service_class := qos.get("type")) != SERVICE_CLASS:
        return Unrepresentable(
            f'{label}: service class is "{service_class}", not "{SERVICE_CLASS}"'
        )
    stated = rx.get("priority")
    priority = PRIORITIES.get(stated) if isinstance(stated, str) else None
    if priority is None or tx.get("priority") != priority:
        return Unrepresentable(
            f'{label}: priority is "{rx.get("priority")}" in'
            f' and "{tx.get("priority")}" out'
        )
    if problem := (
        expect(f"{label} rxScheduler", rx, TYPICAL_SCHEDULER)
        or expect(f"{label} txScheduler", tx, TYPICAL_SCHEDULER)
        or expect(f"{label} action", action, TYPICAL_ACTION, TYPICAL_ACTION_IF_PRESENT)
    ):
        return problem
    for key, route_policy in ROUTE_POLICIES.items():
        typical: dict[str, Json] = {**TYPICAL_ROUTE, "routePolicy": route_policy}
        route = as_object(action.get(key))
        if problem := unknown_key(
            f"{label} {key}", route, typical, TYPICAL_ROUTE_IF_PRESENT
        ) or expect(f"{label} {key}", route, typical, TYPICAL_ROUTE_IF_PRESENT):
            return problem
    return built(label, lambda: PolicyAction(priority=priority))


def _match(label: str, match: dict[str, Json], names: Names) -> Read[PolicyMatch]:
    if problem := unknown_key(
        f"{label} match",
        match,
        ("appid",),
        DESTINATION_KEYS,
        TYPICAL_MATCH,
        TYPICAL_POLICY_MATCH_IF_PRESENT,
    ) or expect(
        f"{label} match", match, TYPICAL_MATCH, TYPICAL_POLICY_MATCH_IF_PRESENT
    ):
        return problem
    application = None
    if (app_id := match.get("appid")) != -1:
        application = (
            names.applications.get(app_id) if isinstance(app_id, int) else None
        )
        if application is None:
            return Unrepresentable(f"{label}: no application has ID {app_id}")
    destination = rule_destination(label, match, names)
    if isinstance(destination, Unrepresentable):
        return destination
    if application is None and destination is None:
        return Unrepresentable(f"{label}: matches any traffic")
    return built(
        label, lambda: PolicyMatch(application=application, destination=destination)
    )


def _rule(row: Json, names: Names, *, conditional: bool) -> Read[BusinessPolicyRule]:
    item = as_object(row)
    name = item.get("name")
    if not isinstance(name, str):
        return Unrepresentable("business policy rule: a rule without a name")
    label = f"business policy rule {name!r}"
    if problem := unknown_key(label, item, RULE_KEYS):
        return problem
    match = _match(label, as_object(item.get("match")), names)
    if isinstance(match, Unrepresentable):
        return match
    action = _action(label, as_object(item.get("action")), conditional=conditional)
    if isinstance(action, Unrepresentable):
        return action
    return built(
        label, lambda: BusinessPolicyRule(name=name, match=match, action=action)
    )


def _conditional_backhaul(wire: ProfileWire) -> set[str]:
    def on(_: str, entry: dict[str, Json]) -> Read[bool] | None:
        vpn = as_object(entry.get("vpn"))
        return True if vpn.get("conditionalBackhaul") is True else None

    return set(per_segment(wire, "deviceSettings", on))


@dataclass
class ProfileBusinessPolicy(ProfileSegmentBinding[tuple[BusinessPolicyRule, ...]]):
    """Reads each segment's rules; segments without rules are left out."""

    field: str = "business_policy"

    @override
    def get(
        self, wire: ProfileWire, names: Names
    ) -> dict[str, Read[tuple[BusinessPolicyRule, ...]]]:
        """The rules of each segment that has some, or why not."""
        conditional = _conditional_backhaul(wire)

        def segment(
            name: str, entry: dict[str, Json]
        ) -> Read[tuple[BusinessPolicyRule, ...]] | None:
            rows = entry.get("rules")
            if not is_list(rows) or not rows:
                return None
            on = name in conditional
            return read_rules(
                "business policy", rows, lambda row: _rule(row, names, conditional=on)
            )

        return per_segment(wire, "QOS", segment)


BUSINESS_POLICY: Final = ProfileBusinessPolicy()
