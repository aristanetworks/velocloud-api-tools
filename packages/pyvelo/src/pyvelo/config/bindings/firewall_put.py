"""Writes of a profile's outbound firewall rules and a new profile's settings."""

from collections.abc import Mapping

from pyvelo.config.bindings.desired import Desired
from pyvelo.config.bindings.firewall_get import read_rule
from pyvelo.config.bindings.helpers import as_object, rows_at
from pyvelo.config.bindings.put_helpers import (
    put_keyed,
    segment_entry,
    stamped,
    with_module,
)
from pyvelo.config.bindings.rules_get import ANY_NUMBER, V6_KEYS
from pyvelo.config.bindings.rules_put import group_refs, rule_name, write_traffic
from pyvelo.config.model.profile import FirewallMatch, FirewallRule
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json
from pyvelo.wire.fills import completed, newest_fill


def _write_ip_version(match: dict[str, Json], wanted: FirewallMatch) -> None:
    if wanted.needs_ipv4:
        match["ipVersion"] = "IPv4"
        for key in V6_KEYS:
            match.pop(key, None)
    else:
        match |= {"ipVersion": "IPv4v6", **dict.fromkeys(sorted(V6_KEYS), "any")}


def _patch(row: dict[str, Json], rule: FirewallRule, ctx: Desired) -> None:
    row["name"] = rule.name
    row["action"] = as_object(row.get("action")) | {"allow_or_deny": rule.action}
    match = as_object(row.get("match"))
    wanted = rule.match
    label = f"firewall rule {rule.name!r}"
    write_traffic(label, match, wanted, ctx, null_unset_group=True)
    application = wanted.application
    match |= {
        "appid": ANY_NUMBER if application is None else ctx.application(application),
        "classid": ANY_NUMBER,
    }
    _write_ip_version(match, wanted)
    row["match"] = match


def _stamp(rule: FirewallRule, ctx: Desired) -> dict[str, Json]:
    row = stamped("firewall_rule")
    row.pop("ruleLogicalId", None)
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
            entry["outbound"] = list(
                put_keyed(
                    rows_at(entry, "outbound"),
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
