"""Reads of a profile's outbound firewall rules per segment."""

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
    RULE_KEYS,
    TRAFFIC_KEYS,
    TYPICAL_MATCH,
    TYPICAL_MATCH_IF_PRESENT,
    V6_KEYS,
    application_name,
    read_rules,
    read_traffic,
)
from pyvelo.config.flatten import render_value
from pyvelo.config.model.profile import FirewallMatch, FirewallRule
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.base import is_int
from pyvelo.core.json import ABSENT, Json, is_list

TYPICAL_RULE: Final[dict[str, Json]] = {
    "hostedLoggingEnabled": False,
    "syslogForwardingEnabled": False,
}
TYPICAL_RULE_IF_PRESENT: Final[dict[str, Json]] = {
    "comments": None,
    "loggingEnabled": False,
    "securityServiceGroup": None,
}
TYPICAL_FIREWALL_MATCH: Final[dict[str, Json]] = {
    k: v for k, v in TYPICAL_MATCH.items() if k not in TRAFFIC_KEYS
}
TYPICAL_FIREWALL_MATCH_IF_PRESENT: Final[dict[str, Json]] = {
    **TYPICAL_MATCH_IF_PRESENT,
    "smac": "any",
    "vlan_type": "end-to-end",
}
_IPV4_MATCH: Final[dict[str, Json]] = {
    **{k: v for k, v in TYPICAL_FIREWALL_MATCH.items() if k not in V6_KEYS},
    "ipVersion": "IPv4",
}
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
    what = "an IPv4 prefix" if found.prefix_sides else "icmp"
    return Unrepresentable(
        f"{label}: {what} on a rule for both IP versions, which the VCO refuses"
    )


def _match(label: str, match: dict[str, Json], names: Names) -> Read[FirewallMatch]:
    ipv4 = _is_ipv4_rule(match)
    typical = _IPV4_MATCH if ipv4 else TYPICAL_FIREWALL_MATCH
    at = f"{label} match"
    if problem := unknown_key(
        at, match, _FIREWALL_MATCH_KEYS, typical, TYPICAL_FIREWALL_MATCH_IF_PRESENT
    ) or expect(at, match, typical, TYPICAL_FIREWALL_MATCH_IF_PRESENT):
        return problem
    app_id = match.get("appid", ABSENT)
    if not is_int(app_id):
        return Unrepresentable(f"{at}: appid is {render_value(app_id)}, not an ID")
    application = application_name(label, app_id, names)
    if isinstance(application, Unrepresentable):
        return application
    traffic = read_traffic(label, match, names)
    if isinstance(traffic, Unrepresentable):
        return traffic
    found = built(label, lambda: FirewallMatch(application=application, **traffic))
    if isinstance(found, Unrepresentable):
        return found
    return _family_problem(label, found, ipv4=ipv4) or found


def read_rule(row: Json, names: Names) -> Read[FirewallRule]:
    """One outbound firewall rule, or why it is unrepresentable."""
    item = as_object(row)
    name = item.get("name")
    if not isinstance(name, str):
        return Unrepresentable("firewall rule: a rule without a name")
    label = f"firewall rule {name!r}"
    verdict = as_object(item.get("action"))
    if problem := (
        unknown_key(label, item, RULE_KEYS, TYPICAL_RULE, TYPICAL_RULE_IF_PRESENT)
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
    return built(
        label,
        lambda: FirewallRule(
            name=name, match=match, action="allow" if action == "allow" else "deny"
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
