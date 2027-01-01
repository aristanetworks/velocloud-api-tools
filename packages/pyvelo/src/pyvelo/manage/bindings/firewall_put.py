"""Writes of a profile's outbound firewall rules and a new profile's settings."""

from collections.abc import Mapping
from typing import Final

from pyvelo.core.json import Json
from pyvelo.manage.bindings.desired import Desired, PutError
from pyvelo.manage.bindings.firewall_get import (
    COMMENTS_KEY,
    FIREWALL_IPV6,
    comment_messages,
    read_rule,
)
from pyvelo.manage.bindings.helpers import as_list, as_object, rows_at
from pyvelo.manage.bindings.put_helpers import (
    put_keyed,
    segment_entry,
    stamped,
    with_module,
)
from pyvelo.manage.bindings.rules_get import GROUP_KINDS
from pyvelo.manage.bindings.rules_put import (
    group_refs,
    rule_name,
    write_ip_version,
    write_traffic,
)
from pyvelo.manage.model.common import ANY_NUMBER
from pyvelo.manage.model.profile import COMMENTS_ONLY_ADDED, FirewallRule, only_adds
from pyvelo.manage.snapshot import RULE_LISTS, ProfileWire
from pyvelo.wire.fills import completed, newest_fill

_GROUP_KEYS: Final = frozenset(k for group in GROUP_KINDS for k in group.match_keys)


def _comments(
    label: str, row: dict[str, Json], rule: FirewallRule, ctx: Desired
) -> None:
    """Appends the rule's comments the row lacks; stored entries stay as read."""
    if rule.comments is None:
        return
    entries = as_list(row.get(COMMENTS_KEY))
    held = comment_messages(entries)
    if held is None or not only_adds(held, rule.comments):
        raise PutError(f"{label}: {COMMENTS_ONLY_ADDED}")
    added = rule.comments[len(held) :]
    if not added:
        return
    if ctx.comment_stamp is None:
        raise PutError(f"{label}: the run has no author for the comments it adds")
    row[COMMENTS_KEY] = [*entries, *map(ctx.comment_stamp.entry, added)]


def _patch(row: dict[str, Json], rule: FirewallRule, ctx: Desired) -> None:
    row["name"] = rule.name
    action = as_object(row.get("action")) | {"allow_or_deny": rule.action}
    match = as_object(row.get("match"))
    wanted = rule.match
    label = f"firewall rule {rule.name!r}"
    _comments(label, row, rule, ctx)
    write_traffic(label, match, wanted, ctx, null_unset_group=True)
    application = wanted.application
    match |= {
        "appid": ANY_NUMBER if application is None else ctx.application(application),
        "classid": ANY_NUMBER,
    }
    write_ip_version(match, action, FIREWALL_IPV6, ipv4=wanted.needs_ipv4)
    row |= {"match": match, "action": action}


def _stamp(rule: FirewallRule, ctx: Desired) -> dict[str, Json]:
    row = stamped("firewall_rule")
    row.pop("ruleLogicalId", None)
    match = as_object(row.get("match"))
    row["match"] = {k: v for k, v in match.items() if k not in _GROUP_KEYS}
    _patch(row, rule, ctx)
    return row


def put_firewall(
    wire: ProfileWire, value: Mapping[str, tuple[FirewallRule, ...]], ctx: Desired
) -> ProfileWire:
    """*wire* with the outbound rules of each segment named made *value*, in order."""

    def change(module: dict[str, Json]) -> None:
        data = as_object(module.get("data"))
        for segment, rules in value.items():
            entry = segment_entry(data, segment, "firewall")
            entry[RULE_LISTS["firewall"]] = list(
                put_keyed(
                    rows_at(entry, RULE_LISTS["firewall"]),
                    [(rule.name, rule) for rule in rules],
                    rule_name,
                    lambda row, rule: read_rule(row, ctx.names) == rule,
                    lambda row, rule: _patch(row, rule, ctx),
                    lambda _, rule: _stamp(rule, ctx),
                    ordered=True,
                )
            )
        group_refs(module, ctx)

    return with_module(wire, "firewall", change)


def put_creation_settings(wire: ProfileWire, ctx: Desired) -> ProfileWire:
    """*wire* with a new profile's firewall settings completed with the newest fill.

    The fill's rule keys are left to the write's own fill, after the put.
    """
    del ctx

    def change(module: dict[str, Json]) -> None:
        data = as_object(module.get("data"))
        module["data"] = completed("firewall", data, newest_fill(), rows=False)

    return with_module(wire, "firewall", change)
