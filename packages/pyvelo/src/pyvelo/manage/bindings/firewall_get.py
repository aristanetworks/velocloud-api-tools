"""Reads of a profile's outbound firewall rules per segment."""

from typing import Final

from pyvelo.core.json import ABSENT, Json, is_list
from pyvelo.manage.bindings.base import (
    KeyedBinding,
    Names,
    Read,
    Unrepresentable,
)
from pyvelo.manage.bindings.helpers import (
    as_list,
    as_object,
    built,
    expect,
    per_segment,
    unknown_key,
)
from pyvelo.manage.bindings.rules_get import (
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
from pyvelo.manage.model.profile import FirewallMatch, FirewallRule
from pyvelo.manage.snapshot import RULE_LISTS, ProfileWire

TYPICAL_RULE: Final[dict[str, Json]] = {
    "hostedLoggingEnabled": False,
    "syslogForwardingEnabled": False,
}
TYPICAL_RULE_IF_PRESENT: Final[dict[str, Json]] = {
    "loggingEnabled": False,
    "securityServiceGroup": None,
}
_TYPICAL_FIREWALL_MATCH: Final[dict[str, Json]] = {
    k: v for k, v in TYPICAL_MATCH.items() if k not in TRAFFIC_KEYS
}
_TYPICAL_FIREWALL_MATCH_IF_PRESENT: Final[dict[str, Json]] = {
    **TYPICAL_MATCH_IF_PRESENT,
    "smac": "any",
    "vlan_type": "end-to-end",
}
_IPV4_MATCH: Final[dict[str, Json]] = {
    **{k: v for k, v in _TYPICAL_FIREWALL_MATCH.items() if k not in V6_KEYS},
    "ipVersion": "IPv4",
}
FIREWALL_IPV6: Final = Ipv6Keys(match=ANY_IPV6, action={})
COMMENTS_KEY: Final = "comments"
_FIREWALL_RULE_KEYS: Final = frozenset({*RULE_KEYS, COMMENTS_KEY})
_FIREWALL_MATCH_KEYS: Final = frozenset({*TRAFFIC_KEYS, "appid"})
ACTIONS: Final = ("allow", "deny")


def _is_ipv4_rule(match: dict[str, Json]) -> bool:
    return match.get("ipVersion") == "IPv4"


def _family_problem(
    label: str, found: FirewallMatch, *, ipv4: bool
) -> Unrepresentable | None:
    if found.needs_ipv4 == ipv4:
        return None
    if ipv4:
        return Unrepresentable(
            f"{label}: an IPv4-only rule reads only with an IPv4 prefix or icmp"
        )
    what = " and ".join(found.ipv4_only_parts)
    return Unrepresentable(
        f"{label}: {what} on a rule for both IP versions, which the VCO refuses"
    )


def _match(label: str, match: dict[str, Json], names: Names) -> Read[FirewallMatch]:
    ipv4 = _is_ipv4_rule(match)
    typical = _IPV4_MATCH if ipv4 else _TYPICAL_FIREWALL_MATCH
    at = f"{label} match"
    if problem := unknown_key(
        at, match, _FIREWALL_MATCH_KEYS, typical, _TYPICAL_FIREWALL_MATCH_IF_PRESENT
    ) or expect(at, match, typical, _TYPICAL_FIREWALL_MATCH_IF_PRESENT):
        return problem
    application = application_name(label, match.get("appid", ABSENT), names)
    if isinstance(application, Unrepresentable):
        return application
    traffic = read_traffic(label, match, names)
    if isinstance(traffic, Unrepresentable):
        return traffic
    found = built(label, lambda: FirewallMatch(application=application, **traffic))
    if isinstance(found, Unrepresentable):
        return found
    return _family_problem(label, found, ipv4=ipv4) or found


def comment_messages(stored: Json) -> tuple[str, ...] | None:
    """Each stored comment's message, oldest first; None when one has no text."""
    if not is_list(stored):
        return None
    messages = [as_object(entry).get("message") for entry in stored]
    texts = [m for m in messages if isinstance(m, str) and m]
    return tuple(texts) if len(texts) == len(messages) else None


def _comments(label: str, stored: Json) -> Read[tuple[str, ...] | None]:
    if stored is None or stored == []:
        return None
    messages = comment_messages(stored)
    if messages is None:
        return Unrepresentable(f"{label}: a stored comment has no text message")
    return messages


def read_rule(row: Json, names: Names) -> Read[FirewallRule]:
    """One outbound firewall rule, or why it is unrepresentable."""
    item = as_object(row)
    name = item.get("name")
    if not isinstance(name, str):
        return Unrepresentable("firewall rule: a rule without a name")
    label = f"firewall rule {name!r}"
    verdict = as_object(item.get("action"))
    if problem := (
        unknown_key(
            label, item, _FIREWALL_RULE_KEYS, TYPICAL_RULE, TYPICAL_RULE_IF_PRESENT
        )
        or unknown_key(f"{label} action", verdict, ("allow_or_deny",))
        or expect(label, item, TYPICAL_RULE, TYPICAL_RULE_IF_PRESENT)
    ):
        return problem
    action = verdict.get("allow_or_deny")
    if action not in ACTIONS:
        return Unrepresentable(f"{label}: action {action!r} is not allow or deny")
    match = _match(label, as_object(item.get("match")), names)
    if isinstance(match, Unrepresentable):
        return match
    comments = _comments(label, item.get(COMMENTS_KEY))
    if isinstance(comments, Unrepresentable):
        return comments
    return built(
        label,
        lambda: FirewallRule(
            name=name,
            match=match,
            action="allow" if action == "allow" else "deny",
            comments=comments,
        ),
    )


def firewall_rule_reads(
    wire: ProfileWire, names: Names
) -> Read[dict[str, Read[list[Read[FirewallRule]]]]]:
    """Each segment's outbound rules, each one read or why it cannot be."""
    return per_segment(
        wire,
        "firewall",
        lambda _, entry: [
            read_rule(r, names) for r in as_list(entry.get(RULE_LISTS["firewall"]))
        ],
    )


def _firewalls(
    wire: ProfileWire, names: Names
) -> Read[dict[str, Read[tuple[FirewallRule, ...]]]]:
    """Each segment's outbound rules; segments without rules are left out."""

    def segment(
        _: str, entry: dict[str, Json]
    ) -> Read[tuple[FirewallRule, ...]] | None:
        rows = entry.get(RULE_LISTS["firewall"])
        if not is_list(rows) or not rows:
            return None
        return read_rules("firewall", rows, lambda row: read_rule(row, names))

    return per_segment(wire, "firewall", segment)


FIREWALL: Final = KeyedBinding[ProfileWire, tuple[FirewallRule, ...]](
    "firewall", _firewalls, "firewall"
)
