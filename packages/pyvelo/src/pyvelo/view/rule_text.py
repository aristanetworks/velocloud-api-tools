"""Rules in words: what a rule matches and what the matched traffic gets."""

from collections.abc import Mapping
from ipaddress import IPv4Network
from typing import Final

from pyvelo.manage.model.common import number_bounds
from pyvelo.manage.model.policy import (
    BusinessPolicyRule,
    DefaultRuleAction,
    InternetRoute,
    PolicyMatch,
    PolicyRoutes,
    Scope,
    Steering,
)
from pyvelo.manage.model.profile import FirewallRule
from pyvelo.manage.model.rule_match import Endpoint, RuleMatch, Side
from pyvelo.manage.state_text import json_text
from pyvelo.view.answer import clipped, shown_name

_SIDES: Final[Mapping[Side, str]] = {"source": "from", "destination": "to"}
_PORTS: Final[Mapping[Side, str]] = {"source": "source ports", "destination": "ports"}
_SCOPES: Final[Mapping[Scope, str]] = {
    "any": "",
    "internet": "internet traffic only",
    "edge": "traffic to other edges only",
}
_USUAL_ROUTES: Final = PolicyRoutes()
_USUAL_STEERING: Final = Steering()
USUAL_ACTION: Final = (
    f"left out where usual: internet {_USUAL_ROUTES.internet},"
    f" edges {_USUAL_ROUTES.edges}, NSDs {_USUAL_ROUTES.nsds},"
    f" links {_USUAL_STEERING.mode}"
)
_BACKHAUL: Final[InternetRoute] = "backhaul"
_LONGEST_COMMENT: Final = 160


def _end_text(end: Endpoint) -> str:
    if isinstance(end, IPv4Network):
        return str(end)
    groups = (("group", end.address_group), ("service group", end.service_group))
    return " and ".join(
        f"{kind} {shown_name(n)}" for kind, n in groups if n is not None
    )


def match_text(match: RuleMatch) -> str:
    """The traffic *match* takes, in words; `any` for all of it."""
    parts: list[str] = []
    if match.application is not None:
        parts.append(f"application {shown_name(match.application)}")
    if isinstance(match, PolicyMatch):
        if match.category is not None:
            parts.append(f"category {shown_name(match.category)}")
        if match.ip_version == "ipv4" and not match.needs_ipv4:
            parts.append("IPv4 only")
    if match.protocol is not None:
        parts.append(match.protocol)
    for side, end in match.sides.items():
        if end is not None:
            parts.append(f"{_SIDES[side]} {_end_text(end)}")
        if (ports := match.side_ports[side]) is not None:
            low, high = number_bounds(ports)
            span = str(low) if low == high else f"{low}-{high}"
            parts.append(f"{_PORTS[side]} {span}")
    return " ".join(parts) or "any"


def _steering_text(steering: Steering) -> str:
    target = steering.transport_group or ""
    if steering.port is not None:
        target = f"port {shown_name(steering.port)}"
    limits = [
        f"{value}{unit}"
        for value, unit in (
            (steering.loss_pct, "% loss"),
            (steering.jitter_ms, " ms jitter"),
        )
        if value is not None
    ]
    above = f"above {' or '.join(limits)}" if limits else ""
    return " ".join(part for part in ("links", steering.mode, target, above) if part)


def action_text(action: DefaultRuleAction) -> str:
    """What *action* gives its traffic; routes and links only where not the usual."""
    parts = [f"{action.priority} {action.service_class}"]
    routes = action.routes
    if routes.internet == _BACKHAUL:
        hubs = ", ".join(map(shown_name, action.backhaul_hubs))
        parts.append(f"internet backhaul through {hubs}")
    elif routes.internet != _USUAL_ROUTES.internet:
        parts.append(f"internet {routes.internet}")
    if routes.edges != _USUAL_ROUTES.edges:
        parts.append(f"edges {routes.edges}")
    if routes.nsds != _USUAL_ROUTES.nsds:
        parts.append(f"NSDs {routes.nsds}")
    if action.steering != _USUAL_STEERING:
        parts.append(_steering_text(action.steering))
    return ", ".join(parts)


def comment_text(rule: FirewallRule) -> str:
    """The rule's comments, quoted on one line; nothing where it has none."""
    if not rule.comments:
        return ""
    quoted = ", ".join(map(json_text, rule.comments))
    return f"  comment {clipped(quoted, _LONGEST_COMMENT)}"


def policy_match_text(rule: BusinessPolicyRule) -> str:
    """The traffic a business policy rule takes, with the destinations it is for."""
    scope = _SCOPES[rule.action.scope]
    return ", ".join(part for part in (match_text(rule.match), scope) if part)
