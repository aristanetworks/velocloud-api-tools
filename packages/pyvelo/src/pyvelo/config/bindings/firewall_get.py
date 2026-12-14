"""Reads of a profile's outbound firewall rules per segment."""

from ipaddress import IPv4Network
from typing import Final

from pyvelo.config.bindings.base import (
    Names,
    Read,
    SegmentBinding,
    Unrepresentable,
)
from pyvelo.config.bindings.helpers import (
    as_object,
    built,
    expect,
    per_segment,
    unknown_key,
)
from pyvelo.config.bindings.rules_get import (
    DESTINATION_KEYS,
    RULE_KEYS,
    TYPICAL_MATCH,
    TYPICAL_MATCH_IF_PRESENT,
    V6_KEYS,
    read_rules,
    rule_destination,
)
from pyvelo.config.model.profile import Destination, FirewallMatch, FirewallRule
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json, is_list

TYPICAL_RULE: Final[dict[str, Json]] = {
    "hostedLoggingEnabled": False,
    "syslogForwardingEnabled": False,
}
TYPICAL_RULE_IF_PRESENT: Final[dict[str, Json]] = {
    "comments": None,
    "loggingEnabled": False,
    "securityServiceGroup": None,
}
TYPICAL_FIREWALL_MATCH: Final[dict[str, Json]] = {"appid": -1, **TYPICAL_MATCH}
TYPICAL_FIREWALL_MATCH_IF_PRESENT: Final[dict[str, Json]] = {
    **TYPICAL_MATCH_IF_PRESENT,
    "dPortGroup": None,
    "smac": "any",
    "vlan_type": "end-to-end",
}
IPV4_PREFIX_MATCH: Final[dict[str, Json]] = {
    **{k: v for k, v in TYPICAL_FIREWALL_MATCH.items() if k not in V6_KEYS},
    "ipVersion": "IPv4",
}
ACTIONS: Final = ("allow", "deny")


def _typical_match(
    match: dict[str, Json], destination: Read[Destination | None]
) -> dict[str, Json]:
    if isinstance(destination, IPv4Network) and match.get("ipVersion") == "IPv4":
        return IPV4_PREFIX_MATCH
    return TYPICAL_FIREWALL_MATCH


def read_rule(row: Json, names: Names) -> Read[FirewallRule]:
    """One outbound firewall rule, or why it is unrepresentable."""
    item = as_object(row)
    name = item.get("name")
    if not isinstance(name, str):
        return Unrepresentable("firewall rule: a rule without a name")
    label = f"firewall rule {name!r}"
    match, verdict = as_object(item.get("match")), as_object(item.get("action"))
    destination = rule_destination(label, match, names)
    typical = _typical_match(match, destination)
    if problem := (
        unknown_key(label, item, RULE_KEYS, TYPICAL_RULE, TYPICAL_RULE_IF_PRESENT)
        or unknown_key(
            f"{label} match",
            match,
            DESTINATION_KEYS,
            typical,
            TYPICAL_FIREWALL_MATCH_IF_PRESENT,
        )
        or unknown_key(f"{label} action", verdict, ("allow_or_deny",))
        or expect(label, item, TYPICAL_RULE, TYPICAL_RULE_IF_PRESENT)
        or expect(
            f"{label} match",
            match,
            typical,
            TYPICAL_FIREWALL_MATCH_IF_PRESENT,
        )
    ):
        return problem
    action = verdict.get("allow_or_deny")
    if action not in ACTIONS:
        return Unrepresentable(f"{label}: action {action!r} is not allow or deny")
    if isinstance(destination, Unrepresentable):
        return destination
    return built(
        label,
        lambda: FirewallRule(
            name=name,
            match=FirewallMatch(destination=destination),
            action="allow" if action == "allow" else "deny",
        ),
    )


def _firewalls(
    wire: ProfileWire, names: Names
) -> Read[dict[str, Read[tuple[FirewallRule, ...]]]]:
    """Each segment's outbound rules; segments without rules are left out."""

    def segment(
        _: str, entry: dict[str, Json]
    ) -> Read[tuple[FirewallRule, ...]] | None:
        rows = entry.get("outbound")
        if not is_list(rows) or not rows:
            return None
        return read_rules("firewall", rows, lambda row: read_rule(row, names))

    return per_segment(wire, "firewall", segment)


FIREWALL: Final = SegmentBinding[ProfileWire, tuple[FirewallRule, ...]](
    "firewall", _firewalls, "firewall"
)
