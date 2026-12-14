"""Reads of a profile's outbound firewall rules per segment."""

from dataclasses import dataclass
from typing import Final, override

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
    module_data,
    read_each,
    segment_name,
    unknown_key,
)
from pyvelo.config.bindings.rules import (
    DESTINATION_KEYS,
    RULE_KEYS,
    TYPICAL_MATCH,
    TYPICAL_MATCH_IF_PRESENT,
    rule_destination,
)
from pyvelo.config.model.profile import FirewallMatch, FirewallRule
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json, is_dict, is_list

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
ACTIONS: Final = ("allow", "deny")


def _rule(row: Json, names: Names) -> Read[FirewallRule]:
    item = as_object(row)
    name = item.get("name")
    if not isinstance(name, str):
        return Unrepresentable("firewall rule: a rule without a name")
    label = f"firewall rule {name!r}"
    match, verdict = as_object(item.get("match")), as_object(item.get("action"))
    if problem := (
        unknown_key(label, item, RULE_KEYS, TYPICAL_RULE, TYPICAL_RULE_IF_PRESENT)
        or unknown_key(
            f"{label} match",
            match,
            DESTINATION_KEYS,
            TYPICAL_FIREWALL_MATCH,
            TYPICAL_FIREWALL_MATCH_IF_PRESENT,
        )
        or unknown_key(f"{label} action", verdict, ("allow_or_deny",))
        or expect(label, item, TYPICAL_RULE, TYPICAL_RULE_IF_PRESENT)
        or expect(
            f"{label} match",
            match,
            TYPICAL_FIREWALL_MATCH,
            TYPICAL_FIREWALL_MATCH_IF_PRESENT,
        )
    ):
        return problem
    action = verdict.get("allow_or_deny")
    if action not in ACTIONS:
        return Unrepresentable(f"{label}: action {action!r} is not allow or deny")
    destination = rule_destination(label, match, names)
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


@dataclass
class ProfileFirewall(ProfileSegmentBinding[tuple[FirewallRule, ...]]):
    """Reads each segment's outbound rules; segments without rules are left out."""

    field: str = "firewall"

    @override
    def get(
        self, wire: ProfileWire, names: Names
    ) -> dict[str, Read[tuple[FirewallRule, ...]]]:
        """The outbound rules of each segment that has some, or why not."""
        entries = module_data(wire, "firewall").get("segments")
        found: dict[str, Read[tuple[FirewallRule, ...]]] = {}
        for entry in entries if is_list(entries) else []:
            rows = entry.get("outbound") if is_dict(entry) else None
            if is_dict(entry) and is_list(rows) and rows:
                found[segment_name(entry)] = read_each(
                    rows, lambda row: _rule(row, names)
                )
        return found


FIREWALL: Final = ProfileFirewall()
