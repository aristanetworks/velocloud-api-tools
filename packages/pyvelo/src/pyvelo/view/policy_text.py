"""What a stored business policy rule gives its traffic, in words."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from pyvelo.core.json import is_dict, is_list
from pyvelo.manage.bindings.helpers import as_object
from pyvelo.manage.bindings.policy_action_get import (
    BACKHAUL_CFG,
    HUB_ENTRY,
    HUB_ENTRY_KEYS,
    INTERNET_ROUTES,
    NO_NAT,
    NSD_ROUTE_TYPE,
    NSD_ROUTES,
    OVERLAY_DSCP,
    PRIORITIES,
    ROUTE_ACTIONS,
    SCOPES,
    SERVICE_CLASSES,
    TYPICAL_SCHEDULER,
    Place,
)
from pyvelo.manage.bindings.policy_steering_get import (
    LINK_POLICIES,
    NO_SLA,
    OFF_LOSS,
    SERVICE_GROUPS,
    SPELLINGS,
)
from pyvelo.manage.bindings.vpn_get import hub_services
from pyvelo.manage.model.policy import PolicyRoutes, Scope, Steering
from pyvelo.view.answer import shown_name
from pyvelo.view.layers import Subject
from pyvelo.view.match_text import Cell, service_text
from pyvelo.view.stored_rule import (
    Say,
    StoredRule,
    flag,
    number,
    one_of,
    text,
    usual,
)

ACTION: Final = "action"
_INTERNET: Final = ROUTE_ACTIONS[0]
_USUAL_ROUTES: Final = PolicyRoutes()
_USUAL_LINKS: Final = f"links {Steering().mode}"
USUAL_ROUTE: Final = (
    f"usual route, left out: internet {_USUAL_ROUTES.internet},"
    f" edges {_USUAL_ROUTES.edges}, NSDs {_USUAL_ROUTES.nsds}, {_USUAL_LINKS}"
)
_SCOPES: Final[Mapping[Scope, str]] = {
    "any": "",
    "internet": "internet traffic only",
    "edge": "traffic to other edges only",
}
_DESTINATIONS: Final[Mapping[str, str]] = dict(
    zip(ROUTE_ACTIONS, ("internet", "edges", "NSDs"), strict=True)
)
_USUAL_POLICIES: Final[Mapping[str, str]] = dict(
    zip(
        ROUTE_ACTIONS,
        (_USUAL_ROUTES.internet, _USUAL_ROUTES.edges, _USUAL_ROUTES.nsds),
        strict=True,
    )
)
_CORRECTING: Final = LINK_POLICIES["preferredCorrect"]
_SERVICES: Final[Mapping[str, str]] = {
    "dataCenter": "NSD",
    "cloudSecurityService": "cloud security service",
    "wssIntegration": "Symantec WSS service",
}
_LINK_DETAILS: Final[Mapping[str, Say]] = {
    "subinterfaceId": number("subinterface {}"),
    "vlanId": number("VLAN {}"),
    "wanLinkName": text("link named {}", ""),
    "linkInternalLogicalId": text("link ID {}", "auto"),
    "linkCosLogicalId": text("link class of service ID {}", None),
    "icmpLogicalId": text("ICMP probe ID {}", None),
    "linkInnerDscpTag": text("inner DSCP {}", None),
}


def scope_text(rule: StoredRule) -> str:
    """The destinations *rule* is for; nothing for any."""
    words: dict[str, str] = {stored: _SCOPES[scope] for stored, scope in SCOPES.items()}
    words[NSD_ROUTE_TYPE] = "traffic to NSDs only"
    rule.need(ACTION, "routeType")
    return rule.take(ACTION, "routeType", say=one_of(words))


@dataclass(frozen=True)
class _Route:
    """How traffic goes to one kind of destination, over which links, if any goes."""

    policy: str
    links: str
    is_used: bool


def _hubs(rule: StoredRule, at: tuple[str, ...], subject: Subject, place: Place) -> str:
    """The backhaul hubs by name; what is not a hub of the segment is left."""
    path = (*at, "backhaulEdges")
    found: list[str] = []
    rows = rule.value(*path)
    for index, row in enumerate(rows if is_list(rows) else ()):
        hub = as_object(row)
        edge_id = str(hub.get("edgeLogicalId"))
        name = subject.names.edges.get(edge_id)
        rule.take(*path, index, "type", say=usual(HUB_ENTRY["type"]))
        if name is None:
            continue
        found.append(shown_name(name))
        known = hub_services(place.wire, place.segment, edge_id)
        rule.take(*path, index, "logicalId", say=usual(*known))
        for key in HUB_ENTRY_KEYS - {"logicalId"}:
            rule.done(*path, index, key)
    if found:
        rule.take(*at, "type", say=usual(BACKHAUL_CFG["type"]))
    return ", ".join(found)


def _service(rule: StoredRule, at: tuple[str, ...], subject: Subject) -> str:
    """The service traffic is sent through, by the name the lists have for its ID."""
    logical_id = rule.value(*at, "logicalId")
    if not isinstance(logical_id, str) or not logical_id:
        return ""
    noun = rule.take(*at, "type", say=one_of(_SERVICES))
    if not noun:
        noun = "NSD" if at[1] == ROUTE_ACTIONS[2] else "service"
    found = service_text(noun, logical_id, subject.services)
    rule.done(*at, "logicalId")
    known = subject.services.get(logical_id)
    stored = rule.take(*at, "name", say=text("(stored name {})", None, known))
    return f"{found} {stored}".strip()


def _through(rule: StoredRule, key: str, subject: Subject, place: Place) -> str:
    at = (ACTION, key, "routeCfg")
    rule.take(*at, say=usual({}))
    through = [_hubs(rule, at, subject, place), _service(rule, at, subject)]
    for name in ("backhaulEdgesAutoSelection", "bypassGateway"):
        rule.take(*at, name, say=usual(BACKHAUL_CFG[name]))
    for name in ("type", "name", "logicalId", "cloud"):
        rule.take(*at, name, say=usual(None))
    return " and ".join(filter(None, through))


def _port(rule: StoredRule, key: str) -> list[str]:
    """The port steered to; its companion key is given only where it differs."""
    port = rule.value(ACTION, key, "interface")
    usual_companion = port if isinstance(port, str) else "auto"
    if usual_companion != "auto":
        rule.need(ACTION, key, "wanlink")
    return [
        rule.take(ACTION, key, "interface", say=text("port {}", "auto")),
        rule.take(
            ACTION,
            key,
            "wanlink",
            say=text("(stored link {})", usual_companion),
        ),
    ]


def _outer_dscp(rule: StoredRule) -> Say:
    """The outer DSCP tag, where not one that the overlay sets on every route."""
    tags = [rule.value(ACTION, key, "linkOuterDscpTag") for key in ROUTE_ACTIONS]
    internet = INTERNET_ROUTES.get(str(rule.value(ACTION, _INTERNET, "routePolicy")))
    is_usual = internet != "direct" and all(tag == OVERLAY_DSCP for tag in tags)
    return text("outer DSCP {}", None, *([OVERLAY_DSCP] if is_usual else []))


def _links(rule: StoredRule, key: str, above: str) -> str:
    mode = rule.take(ACTION, key, "linkPolicy", say=one_of(LINK_POLICIES))
    groups = {stored: group or "" for stored, group in SERVICE_GROUPS.items()}
    parts = [
        mode,
        rule.take(ACTION, key, "serviceGroup", say=one_of(groups)),
        *_port(rule, key),
        *(rule.take(ACTION, key, k, say=say) for k, say in _LINK_DETAILS.items()),
        rule.take(ACTION, key, "linkOuterDscpTag", say=_outer_dscp(rule)),
        above if mode == _CORRECTING else "",
    ]
    found = " ".join(filter(None, parts))
    return f"links {found}" if found else ""


def _is_used(rule: StoredRule, key: str) -> bool:
    """Whether the rule's traffic can go to the destinations of route action *key*."""
    route_type = rule.value(ACTION, "routeType")
    others = {f"{one}RouteAction" for one in (*SCOPES, NSD_ROUTE_TYPE)} - {key}
    return f"{route_type}RouteAction" not in others & set(ROUTE_ACTIONS)


def _route(
    rule: StoredRule, key: str, above: str, subject: Subject, place: Place
) -> _Route | None:
    is_used = _is_used(rule, key)
    if is_used:
        for name in ("routePolicy", "linkPolicy", "serviceGroup"):
            rule.need(ACTION, key, name)
    else:
        rule.take(ACTION, key, say=usual({}))
    if not is_dict(route := rule.value(ACTION, key)) or not route:
        return None
    words = one_of({**NSD_ROUTES, **INTERNET_ROUTES})
    policy = rule.take(ACTION, key, "routePolicy", say=words)
    through = _through(rule, key, subject, place)
    links = _links(rule, key, above)
    if through:
        policy = f"{policy} through {through}".strip()
    return _Route(policy, links, is_used)


def _limits(rule: StoredRule, service_class: str) -> tuple[str, bool]:
    """The loss and jitter that turn on error correction; whether they are set."""
    stated = {key: rule.value(ACTION, "sla", key) for key in SPELLINGS}
    good = {
        key: value
        for key, value in stated.items()
        if isinstance(value, str) and SPELLINGS[key].fullmatch(value)
    }
    for key in good:
        rule.done(ACTION, "sla", key)
    rule.take(ACTION, "sla", "latencyMs", say=usual(NO_SLA["latencyMs"]))
    rule.take(ACTION, "sla", say=usual(None))
    loss, jitter = good.get("lossPct"), good.get("jitterMs")
    parts = [f"{loss}% loss"] if loss is not None else []
    if jitter is not None and (service_class == "realtime" or jitter != "0"):
        parts.append(f"{jitter} ms jitter")
    is_set = loss not in (None, *OFF_LOSS) or jitter not in (None, "0")
    return f"above {' or '.join(parts)}" if parts else "", is_set


def _routes_text(
    rule: StoredRule, above: str, subject: Subject, place: Place
) -> list[str]:
    """Each route that is not the usual, and the links: once where all are the same."""
    found = {key: _route(rule, key, above, subject, place) for key in ROUTE_ACTIONS}
    routes = {key: route for key, route in found.items() if route is not None}
    parts = [
        f"{_DESTINATIONS[key]} {route.policy}"
        for key, route in routes.items()
        if route.policy not in ("", _USUAL_POLICIES[key])
    ]
    links = {route.links for route in routes.values()}
    if len(links) > 1:
        return parts + [
            f"{_DESTINATIONS[key]} {route.links}"
            for key, route in routes.items()
            if route.links and (route.is_used or route.links != _USUAL_LINKS)
        ]
    return [*parts, *(links - {_USUAL_LINKS, ""})]


def _priority(rule: StoredRule) -> str:
    """The priority; both ways where they differ."""
    ways = {"out": "txScheduler", "in": "rxScheduler"}
    found: dict[str, str] = {}
    for way, key in ways.items():
        rule.need(ACTION, "QoS", key, "priority")
        found[way] = rule.take(ACTION, "QoS", key, "priority", say=one_of(PRIORITIES))
    if found["out"] == found["in"]:
        return found["out"]
    return " and ".join(f"{level} {way}" for way, level in found.items() if level)


def _rate_limits(rule: StoredRule) -> list[str]:
    limits = {"txScheduler": "outbound limit {}%", "rxScheduler": "inbound limit {}%"}
    found = [
        rule.take(ACTION, "QoS", key, "bandwidthCapPct", say=number(words))
        for key, words in limits.items()
    ]
    for key in limits:
        for name, typical in TYPICAL_SCHEDULER.items():
            rule.take(ACTION, "QoS", key, name, say=usual(typical))
    return found


def _nat(rule: StoredRule) -> list[str]:
    found: list[str] = []
    for key, version in (("nat", ""), ("natV6", " for IPv6")):
        rule.take(ACTION, key, say=usual({}))
        for name, what in (("sourceIp", "source"), ("destIp", "destination")):
            words = f"{what} NAT{version} to {{}}"
            found.append(rule.take(ACTION, key, name, say=text(words, NO_NAT[name])))
    found.append(rule.take(ACTION, "natIpVersion", say=text("NAT version {}", None)))
    return found


def _conditional_backhaul(rule: StoredRule, place: Place) -> list[str]:
    """Whether conditional backhaul may be used, where not as the segment has it."""
    wanted = (
        place.conditional and SCOPES.get(str(rule.value(ACTION, "routeType"))) != "edge"
    )
    if wanted:
        rule.need(ACTION, "allowConditionalBh")
        say = flag(off="no conditional backhaul")
    else:
        say = flag(on="conditional backhaul allowed")
    turned_off = flag(on="conditional backhaul turned off")
    return [
        rule.take(ACTION, "allowConditionalBh", say=say),
        rule.take(ACTION, "userDisableConditionalBh", say=turned_off),
    ]


@dataclass(frozen=True)
class Given:
    """What a rule does with its traffic, in words."""

    action: str
    routes: str = ""
    """The routes and links, only where not the usual."""
    extras: str = ""

    @property
    def text(self) -> str:
        """All of it on one line."""
        return ", ".join(filter(None, (self.action, self.routes, self.extras)))

    @property
    def cell(self) -> str:
        """All of it but the routes."""
        return ", ".join(filter(None, (self.action, self.extras)))


def policy_words(rule: StoredRule, subject: Subject, place: Place) -> Given:
    """What *rule* gives its traffic."""
    rule.need(ACTION, "QoS", "type")
    service_class = rule.take(ACTION, "QoS", "type", say=one_of(SERVICE_CLASSES))
    above, is_set = _limits(rule, service_class)
    routes = _routes_text(rule, above, subject, place)
    if is_set and not any(above in part for part in routes):
        routes.append(f"thresholds {above.removeprefix('above ')} that no link uses")
    rule.take(ACTION, "routePolicy", say=usual("auto"))
    encryption = flag(off="no edge to edge encryption")
    extras = [
        *_rate_limits(rule),
        *_nat(rule),
        *_conditional_backhaul(rule, place),
        rule.take(ACTION, "edgeToEdgeEncryption", say=encryption),
    ]
    return Given(
        " ".join(filter(None, (_priority(rule), service_class))),
        ", ".join(filter(None, routes)),
        ", ".join(filter(None, extras)),
    )


def action_cell(key: str) -> Cell:
    """The cell that action field *key* belongs in."""
    if key == "routeType":
        return "to"
    return "route" if key in {*ROUTE_ACTIONS, "sla", "routePolicy"} else "action"
