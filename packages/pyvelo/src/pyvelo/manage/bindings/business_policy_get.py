"""Reads of a profile's business policy per segment: its rules and its default rules."""

from collections.abc import Callable
from typing import Final, Literal

from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.core.narrowing import is_int
from pyvelo.manage.bindings.base import (
    KeyedBinding,
    Names,
    Read,
    Unrepresentable,
)
from pyvelo.manage.bindings.helpers import (
    as_object,
    built,
    expect,
    per_segment,
    read_keyed,
    segments_where,
    unknown_key,
)
from pyvelo.manage.bindings.policy_action_get import (
    NO_NAT_V6,
    Place,
    action_keys,
    read_action,
)
from pyvelo.manage.bindings.rules_get import (
    ANY_HOST,
    ANY_IPV6,
    RULE_KEYS,
    TRAFFIC_KEYS,
    TYPICAL_MATCH,
    TYPICAL_MATCH_IF_PRESENT,
    V6_KEYS,
    Ipv6Keys,
    application_name,
    read_rules,
    read_traffic,
)
from pyvelo.manage.flatten import render_path, render_value
from pyvelo.manage.model.common import ANY_NUMBER
from pyvelo.manage.model.policy import (
    DEFAULT_RULES,
    DEFAULT_SCOPES,
    BusinessPolicyRule,
    DefaultRuleAction,
    DefaultRuleName,
    PolicyAction,
    PolicyMatch,
    scope_problems,
)
from pyvelo.manage.snapshot import RULE_LISTS, ProfileWire

IP_VERSIONS: Final[dict[str, Literal["both", "ipv4"]]] = {
    "IPv4v6": "both",
    "IPv4": "ipv4",
}
POLICY_IPV6: Final = Ipv6Keys(
    match={**ANY_IPV6, "dip_prenat_enabledV6": 0, "sip_prenat_enabledV6": 0},
    action=NO_NAT_V6,
)
TYPICAL_POLICY_MATCH: Final[dict[str, Json]] = {
    k: v
    for k, v in TYPICAL_MATCH.items()
    if k not in {"classid", "ipVersion", *V6_KEYS}
}
POLICY_MATCH_FILLER: Final[dict[str, Json]] = {
    **TYPICAL_MATCH_IF_PRESENT,
    "dip_prenat_enabled": 0,
    "sip_prenat_enabled": 0,
    **{k: v for k, v in POLICY_IPV6.match.items() if k not in V6_KEYS},
}
_TYPICAL_RULE_MATCH: Final[dict[str, Json]] = {
    k: v for k, v in TYPICAL_POLICY_MATCH.items() if k not in TRAFFIC_KEYS
}
_RULE_MATCH_KEYS: Final = frozenset(
    {*TRAFFIC_KEYS, "appid", "classid", "ipVersion", *V6_KEYS}
)
ENCRYPTED: Final[dict[str, Json]] = {"edgeToEdgeEncryption": True}
DEFAULT_MATCH: Final[dict[str, Json]] = {
    **TYPICAL_POLICY_MATCH,
    "appid": -1,
    "classid": -1,
    "dip": "any",
    "dsm": ANY_HOST,
    "ssm": ANY_HOST,
}
_DEFAULT_MATCH_IF_PRESENT: Final[dict[str, Json]] = {
    "ipVersion": "IPv4v6",
    **ANY_IPV6,
}
DEFAULT_PROTOCOLS: Final[dict[DefaultRuleName, int]] = {
    "Default-Internet-UDP": 17,
    "Default-Internet-Other": -1,
    "Default-Any-UDP": 17,
    "Default-Any-Other": -1,
}
DEFAULT_ROUTE_TYPES: Final = {"internet": "edge2Cloud", "any": "edge2Any"}


def _family(
    label: str, match: dict[str, Json], action: dict[str, Json]
) -> Read[Literal["both", "ipv4"]]:
    stated = match.get("ipVersion")
    version = IP_VERSIONS.get(stated) if isinstance(stated, str) else None
    if version is None:
        return Unrepresentable(f"{label} match: ipVersion is {render_value(stated)}")
    if version == "both":
        return expect(f"{label} match", match, ANY_IPV6) or version
    present = [k for k in POLICY_IPV6.match if k in match]
    present += [k for k in POLICY_IPV6.action if k in action]
    if present:
        return Unrepresentable(f"{label}: an {stated} rule has {', '.join(present)}")
    return version


def _what(
    label: str, match: dict[str, Json], names: Names
) -> Read[tuple[str | None, str | None]]:
    app_id, class_id = match.get("appid"), match.get("classid")
    application = application_name(label, app_id, names)
    if isinstance(application, Unrepresentable):
        return application
    if not is_int(app_id) or not is_int(class_id):
        return Unrepresentable(
            f"{label} match: classid is {render_value(class_id)}, not an ID"
        )
    own = names.application_categories.get(app_id)
    category = names.categories.get(class_id)
    if class_id not in (ANY_NUMBER, own) and category is None:
        return Unrepresentable(
            f"{label}: no application category has ID {render_value(class_id)}"
        )
    unstated = class_id in (ANY_NUMBER, own)
    return application, None if unstated else category


def _match(
    label: str, match: dict[str, Json], action: dict[str, Json], names: Names
) -> Read[PolicyMatch]:
    at = f"{label} match"
    if problem := unknown_key(
        at, match, _RULE_MATCH_KEYS, _TYPICAL_RULE_MATCH, POLICY_MATCH_FILLER
    ) or expect(at, match, _TYPICAL_RULE_MATCH, POLICY_MATCH_FILLER):
        return problem
    version = _family(label, match, action)
    if isinstance(version, Unrepresentable):
        return version
    what = _what(label, match, names)
    if isinstance(what, Unrepresentable):
        return what
    traffic = read_traffic(label, match, names)
    if isinstance(traffic, Unrepresentable):
        return traffic
    application, category = what
    return built(
        label,
        lambda: PolicyMatch(
            application=application,
            category=category,
            ip_version=version,
            **traffic,
        ),
    )


def read_rule(row: Json, names: Names, place: Place) -> Read[BusinessPolicyRule]:
    """One business policy rule, or why it is unrepresentable."""
    item = as_object(row)
    name = item.get("name")
    if not isinstance(name, str):
        return Unrepresentable("business policy rule: a rule without a name")
    label = f"business policy rule {name!r}"
    wire_action = as_object(item.get("action"))
    if (
        problem := unknown_key(label, item, RULE_KEYS)
        or unknown_key(
            f"{label} action",
            wire_action,
            action_keys("routeType", "sla", *ENCRYPTED),
        )
        or expect(f"{label} action", wire_action, ENCRYPTED)
    ):
        return problem
    read = read_action(label, wire_action, names, place)
    if isinstance(read, Unrepresentable):
        return read
    scope, parts = read
    action = built(label, lambda: PolicyAction(**parts, scope=scope))
    if isinstance(action, Unrepresentable):
        return action
    match = _match(label, as_object(item.get("match")), wire_action, names)
    if isinstance(match, Unrepresentable):
        return match
    return built(
        label, lambda: BusinessPolicyRule(name=name, match=match, action=action)
    )


def read_default(
    name: DefaultRuleName, row: dict[str, Json], names: Names, place: Place
) -> Read[DefaultRuleAction]:
    """The action of default rule *name*, or why it is unrepresentable."""
    label = f"default rule {name!r}"
    match, wire_action = as_object(row.get("match")), as_object(row.get("action"))
    fixed = {**DEFAULT_MATCH, "proto": DEFAULT_PROTOCOLS[name]}
    scope = DEFAULT_SCOPES[name]
    if problem := (
        unknown_key(label, row, RULE_KEYS)
        or unknown_key(f"{label} match", match, fixed, _DEFAULT_MATCH_IF_PRESENT)
        or expect(f"{label} match", match, fixed, _DEFAULT_MATCH_IF_PRESENT)
        or unknown_key(
            f"{label} action",
            wire_action,
            action_keys("routeType", *ENCRYPTED),
        )
        or expect(f"{label} action", wire_action, {}, ENCRYPTED)
        or expect(
            f"{label} action", wire_action, {"routeType": DEFAULT_ROUTE_TYPES[scope]}
        )
    ):
        return problem
    read = read_action(label, wire_action, names, place)
    if isinstance(read, Unrepresentable):
        return read
    parts = read[1]
    action = built(label, lambda: DefaultRuleAction(**parts))
    if isinstance(action, Unrepresentable):
        return action
    for path, message in scope_problems(scope, action):
        return Unrepresentable(f"{label}: {render_path(path)}: {message}")
    return action


def _defaults(
    rows: list[Json], names: Names, place: Place
) -> Read[dict[DefaultRuleName, DefaultRuleAction]]:
    by_name = {
        as_object(row).get("name"): as_object(row) for row in rows if is_dict(row)
    }
    if len(rows) != len(DEFAULT_RULES) or set(by_name) != set(DEFAULT_RULES):
        listed = [as_object(row).get("name") for row in rows]
        return Unrepresentable(f"default rules: the segment has {render_value(listed)}")

    def read(name: DefaultRuleName) -> Read[tuple[DefaultRuleName, DefaultRuleAction]]:
        action = read_default(name, by_name[name], names, place)
        return action if isinstance(action, Unrepresentable) else (name, action)

    return read_keyed(
        DEFAULT_RULES, read, lambda name: f"default rule {name!r}: listed twice"
    )


def conditional_backhaul(entry: dict[str, Json]) -> bool:
    """Whether a device settings segment entry has conditional backhaul on."""
    return as_object(entry.get("vpn")).get("conditionalBackhaul") is True


def _per_segment[T](
    wire: ProfileWire, key: str, read: Callable[[list[Json], Place], Read[T]]
) -> Read[dict[str, Read[T]]]:
    conditional = segments_where(wire, "deviceSettings", conditional_backhaul)

    def segment(name: str, entry: dict[str, Json]) -> Read[T] | None:
        rows = entry.get(key)
        if not is_list(rows) or not rows:
            return None
        if isinstance(conditional, Unrepresentable):
            return conditional
        return read(rows, Place(wire, name, name in conditional))

    return per_segment(wire, "QOS", segment)


def policy_rule_reads(
    wire: ProfileWire, names: Names
) -> Read[dict[str, Read[list[Read[BusinessPolicyRule]]]]]:
    """Each segment's rules, each one read or why it cannot be."""
    return _per_segment(
        wire,
        RULE_LISTS["QOS"],
        lambda rows, place: [read_rule(row, names, place) for row in rows],
    )


def _policies(
    wire: ProfileWire, names: Names
) -> Read[dict[str, Read[tuple[BusinessPolicyRule, ...]]]]:
    """Each segment's rules; segments without rules are left out."""
    return _per_segment(
        wire,
        RULE_LISTS["QOS"],
        lambda rows, place: read_rules(
            "business policy", rows, lambda row: read_rule(row, names, place)
        ),
    )


def _default_rule_actions(
    wire: ProfileWire, names: Names
) -> Read[dict[str, Read[dict[DefaultRuleName, DefaultRuleAction]]]]:
    """Each segment's default rules' actions; segments without them are left out."""
    return _per_segment(
        wire, "defaults", lambda rows, place: _defaults(rows, names, place)
    )


BUSINESS_POLICY: Final = KeyedBinding[ProfileWire, tuple[BusinessPolicyRule, ...]](
    "business_policy", _policies, "QOS"
)
DEFAULT_RULE_ACTIONS: Final = KeyedBinding[
    ProfileWire, dict[DefaultRuleName, DefaultRuleAction]
]("default_rules", _default_rule_actions, "QOS")
