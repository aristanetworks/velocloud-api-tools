"""Writes of a profile's outbound firewall rules and a new profile's settings."""

from collections.abc import Mapping

from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.firewall_get import (
    COMMENTS_KEY,
    FIREWALL_IPV6,
    comment_messages,
    read_rule,
)
from pyvelo.config.bindings.helpers import as_list, as_object, rows_at
from pyvelo.config.bindings.put_helpers import (
    put_keyed,
    segment_entry,
    stamped,
    with_module,
)
from pyvelo.config.bindings.rules_put import (
    GroupLookup,
    group_refs,
    rule_name,
    write_ip_version,
    write_traffic,
)
from pyvelo.config.model.common import ANY_NUMBER
from pyvelo.config.model.profile import COMMENTS_ONLY_ADDED, FirewallRule, only_adds
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json
from pyvelo.wire.fills import completed, newest_fill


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
    _traffic(row, rule, ctx, ipv4=rule.match.needs_ipv4)


def _traffic(
    row: dict[str, Json], rule: FirewallRule, ctx: Desired | GroupLookup, *, ipv4: bool
) -> None:
    row["name"] = rule.name
    action = as_object(row.get("action")) | {"allow_or_deny": rule.action}
    match = as_object(row.get("match"))
    wanted = rule.match
    label = f"firewall rule {rule.name!r}"
    if isinstance(ctx, Desired):
        _comments(label, row, rule, ctx)
    write_traffic(label, match, wanted, ctx, null_unset_group=True)
    application = wanted.application
    appid = ANY_NUMBER
    if application is not None:
        if not isinstance(ctx, Desired):
            raise PutError("Unverified application")
        appid = ctx.application(application)
    match |= {"appid": appid, "classid": ANY_NUMBER}
    write_ip_version(match, action, FIREWALL_IPV6, ipv4=ipv4)
    row |= {"match": match, "action": action}


def stamp_rule(
    rule: FirewallRule, ctx: Desired | GroupLookup, *, ipv4: bool
) -> dict[str, Json]:
    """Create an outbound rule with no invented logical ID."""
    row = stamped("firewall_rule")
    row.pop("ruleLogicalId", None)
    _traffic(row, rule, ctx, ipv4=ipv4)
    return row


def put_firewall(
    wire: ProfileWire, value: Mapping[str, tuple[FirewallRule, ...]], ctx: Desired
) -> ProfileWire:
    """*wire* with the outbound rules of each segment named made *value*, in order."""

    def change(module: dict[str, Json]) -> None:
        data = as_object(module.get("data"))
        for segment, rules in value.items():
            entry = segment_entry(data, segment, "firewall")
            entry["outbound"] = list(
                put_keyed(
                    rows_at(entry, "outbound"),
                    [(rule.name, rule) for rule in rules],
                    rule_name,
                    lambda row, rule: read_rule(row, ctx.names) == rule,
                    lambda row, rule: _patch(row, rule, ctx),
                    lambda _, rule: stamp_rule(rule, ctx, ipv4=rule.match.needs_ipv4),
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
