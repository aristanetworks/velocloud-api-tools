"""Reads of a profile's business policy per segment: its rules and its default rules."""

from collections.abc import Callable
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
    segments_where,
    shown,
    unknown_key,
)
from pyvelo.config.bindings.policy_action import Place, action_keys, read_action
from pyvelo.config.bindings.rules import (
    DESTINATION_KEYS,
    RULE_KEYS,
    TYPICAL_MATCH,
    TYPICAL_MATCH_IF_PRESENT,
    read_rules,
    rule_destination,
)
from pyvelo.config.model.policy import (
    DEFAULT_RULES,
    DEFAULT_SCOPES,
    BusinessPolicyRule,
    DefaultRuleAction,
    DefaultRuleName,
    PolicyAction,
    PolicyMatch,
)
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json, is_dict, is_list

IP_VERSIONS: Final[dict[str, Literal["both", "ipv4", "ipv6"]]] = {
    "IPv4v6": "both",
    "IPv4": "ipv4",
    "IPv6": "ipv6",
}
FAMILY_KEYS: Final = {
    "ipv4": ("dipV6", "sipV6", "dip_prenat_enabledV6", "sip_prenat_enabledV6"),
    "ipv6": ("dip", "sip", "dip_prenat_enabled", "sip_prenat_enabled"),
}
FAMILY_NAT: Final = {"ipv4": "natV6", "ipv6": "nat"}
TYPICAL_POLICY_MATCH: Final[dict[str, Json]] = {
    k: v
    for k, v in TYPICAL_MATCH.items()
    if k not in {"classid", "ipVersion", "dipV6", "sipV6"}
}
POLICY_MATCH_FILLER: Final[dict[str, Json]] = {
    **TYPICAL_MATCH_IF_PRESENT,
    "dip_prenat_enabled": 0,
    "dip_prenat_enabledV6": 0,
    "sip_prenat_enabled": 0,
    "sip_prenat_enabledV6": 0,
}
TYPICAL_RULE_ACTION: Final[dict[str, Json]] = {"edgeToEdgeEncryption": True}
DEFAULT_ACTION_FILLER: Final[dict[str, Json]] = {"edgeToEdgeEncryption": True}
ANY_HOST: Final = "255.255.255.255"
DEFAULT_MATCH: Final[dict[str, Json]] = {
    "appid": -1,
    "classid": -1,
    "dip": "any",
    "dport_high": -1,
    "dport_low": -1,
    "dscp": -1,
    "dsm": ANY_HOST,
    "dvlan": -1,
    "hostname": "",
    "os_version": -1,
    "sip": "any",
    "sport_high": -1,
    "sport_low": -1,
    "ssm": ANY_HOST,
    "svlan": -1,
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
) -> Read[Literal["both", "ipv4", "ipv6"]]:
    stated = match.get("ipVersion")
    version = IP_VERSIONS.get(stated) if isinstance(stated, str) else None
    if version is None:
        return Unrepresentable(f"{label} match: ipVersion is {shown(stated)}")
    if version == "both":
        return (
            expect(f"{label} match", match, {"dipV6": "any", "sipV6": "any"}) or version
        )
    present = [k for k in FAMILY_KEYS[version] if k in match]
    present += [FAMILY_NAT[version]] if FAMILY_NAT[version] in action else []
    if present:
        return Unrepresentable(f"{label}: an {stated} rule has {', '.join(present)}")
    return version


def _what(label: str, match: dict[str, Json], names: Names) -> Read[dict[str, Json]]:
    app_id, class_id = match.get("appid"), match.get("classid")
    application = names.applications.get(app_id) if isinstance(app_id, int) else None
    if app_id != -1 and application is None:
        return Unrepresentable(f"{label}: no application has ID {app_id}")
    own = names.application_categories.get(app_id) if isinstance(app_id, int) else None
    category = names.categories.get(class_id) if isinstance(class_id, int) else None
    if class_id not in (-1, own) and category is None:
        return Unrepresentable(
            f"{label}: no application category has ID {shown(class_id)}"
        )
    unstated = class_id in (-1, own)
    return {"application": application, "category": None if unstated else category}


def _match(
    label: str, match: dict[str, Json], action: dict[str, Json], names: Names
) -> Read[PolicyMatch]:
    if problem := unknown_key(
        f"{label} match",
        match,
        ("appid", "classid", "ipVersion", "dipV6", "sipV6"),
        DESTINATION_KEYS,
        TYPICAL_POLICY_MATCH,
        POLICY_MATCH_FILLER,
    ) or expect(f"{label} match", match, TYPICAL_POLICY_MATCH, POLICY_MATCH_FILLER):
        return problem
    version = _family(label, match, action)
    if isinstance(version, Unrepresentable):
        return version
    what = _what(label, match, names)
    if isinstance(what, Unrepresentable):
        return what
    destination = rule_destination(label, match, names)
    if isinstance(destination, Unrepresentable):
        return destination
    if not any(what.values()) and destination is None:
        return Unrepresentable(f"{label}: matches any traffic")
    stated = {**what, "destination": destination, "ip_version": version}
    return built(label, lambda: PolicyMatch.model_validate(stated))


def _rule(row: Json, names: Names, place: Place) -> Read[BusinessPolicyRule]:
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
            action_keys("routeType", "sla", *TYPICAL_RULE_ACTION),
        )
        or expect(f"{label} action", wire_action, TYPICAL_RULE_ACTION)
    ):
        return problem
    action = read_action(label, wire_action, names, place)
    if isinstance(action, Unrepresentable):
        return action
    match = _match(label, as_object(item.get("match")), wire_action, names)
    if isinstance(match, Unrepresentable):
        return match
    scope, base = action
    return built(
        label,
        lambda: BusinessPolicyRule(
            name=name,
            match=match,
            action=PolicyAction.model_validate({**base.model_dump(), "scope": scope}),
        ),
    )


def _default(
    name: DefaultRuleName, row: dict[str, Json], names: Names, place: Place
) -> Read[DefaultRuleAction]:
    label = f"default rule {name!r}"
    match, wire_action = as_object(row.get("match")), as_object(row.get("action"))
    fixed = {**DEFAULT_MATCH, "proto": DEFAULT_PROTOCOLS[name]}
    scope = DEFAULT_SCOPES[name]
    if problem := (
        unknown_key(label, row, RULE_KEYS)
        or unknown_key(f"{label} match", match, fixed, ("ipVersion",))
        or expect(f"{label} match", match, fixed, {"ipVersion": "IPv4v6"})
        or unknown_key(
            f"{label} action",
            wire_action,
            action_keys("routeType", *DEFAULT_ACTION_FILLER),
        )
        or expect(f"{label} action", wire_action, {}, DEFAULT_ACTION_FILLER)
        or expect(
            f"{label} action", wire_action, {"routeType": DEFAULT_ROUTE_TYPES[scope]}
        )
    ):
        return problem
    action = read_action(label, wire_action, names, place)
    return action if isinstance(action, Unrepresentable) else action[1]


def _defaults(
    rows: list[Json], names: Names, place: Place
) -> Read[dict[DefaultRuleName, DefaultRuleAction]]:
    by_name = {
        as_object(row).get("name"): as_object(row) for row in rows if is_dict(row)
    }
    if len(rows) != len(DEFAULT_RULES) or set(by_name) != set(DEFAULT_RULES):
        listed = [as_object(row).get("name") for row in rows]
        return Unrepresentable(f"default rules: the segment has {shown(listed)}")
    found: dict[DefaultRuleName, DefaultRuleAction] = {}
    for name in DEFAULT_RULES:
        action = _default(name, by_name[name], names, place)
        if isinstance(action, Unrepresentable):
            return action
        found[name] = action
    return found


def _conditional_backhaul(entry: dict[str, Json]) -> bool:
    return as_object(entry.get("vpn")).get("conditionalBackhaul") is True


def _per_segment[T](
    wire: ProfileWire, key: str, read: Callable[[list[Json], Place], Read[T]]
) -> Read[dict[str, Read[T]]]:
    conditional = segments_where(wire, "deviceSettings", _conditional_backhaul)

    def segment(name: str, entry: dict[str, Json]) -> Read[T] | None:
        rows = entry.get(key)
        if not is_list(rows) or not rows:
            return None
        if isinstance(conditional, Unrepresentable):
            return conditional
        return read(rows, Place(wire, name, name in conditional))

    return per_segment(wire, "QOS", segment)


@dataclass
class ProfileBusinessPolicy(ProfileSegmentBinding[tuple[BusinessPolicyRule, ...]]):
    """Reads each segment's rules; segments without rules are left out."""

    field: str = "business_policy"

    @override
    def get(
        self, wire: ProfileWire, names: Names
    ) -> Read[dict[str, Read[tuple[BusinessPolicyRule, ...]]]]:
        """The rules of each segment that has some, or why not."""
        return _per_segment(
            wire,
            "rules",
            lambda rows, place: read_rules(
                "business policy", rows, lambda row: _rule(row, names, place)
            ),
        )


@dataclass
class ProfileDefaultRules(
    ProfileSegmentBinding[dict[DefaultRuleName, DefaultRuleAction]]
):
    """Reads each segment's fixed default rules; segments without them are left out."""

    field: str = "default_rules"

    @override
    def get(
        self, wire: ProfileWire, names: Names
    ) -> Read[dict[str, Read[dict[DefaultRuleName, DefaultRuleAction]]]]:
        """The default rules' actions of each segment that has them, or why not."""
        return _per_segment(
            wire, "defaults", lambda rows, place: _defaults(rows, names, place)
        )


BUSINESS_POLICY: Final = ProfileBusinessPolicy()
DEFAULT_RULE_ACTIONS: Final = ProfileDefaultRules()
