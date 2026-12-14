"""Writes of a profile's outbound firewall rules and a new profile's settings."""

from collections.abc import Mapping
from typing import Final

from pyvelo.config.bindings.desired import Desired
from pyvelo.config.bindings.firewall_get import read_rule
from pyvelo.config.bindings.helpers import as_object, rows_at
from pyvelo.config.bindings.put_helpers import (
    put_keyed,
    rebuilt,
    segment_entry,
    stamped,
    with_module,
)
from pyvelo.config.bindings.rules_get import rule_destination
from pyvelo.config.bindings.rules_put import group_refs, rule_name, write_destination
from pyvelo.config.model.profile import FirewallRule
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json
from pyvelo.wire import template

RULE_LISTS: Final = frozenset({"segments", "inbound", "inboundV6"})


def _patch(row: dict[str, Json], rule: FirewallRule, ctx: Desired) -> None:
    row["name"] = rule.name
    row["action"] = as_object(row.get("action")) | {"allow_or_deny": rule.action}
    match = as_object(row.get("match"))
    label = f"firewall rule {rule.name!r}"
    if rule_destination(label, match, ctx.names) != rule.match.destination:
        write_destination(match, rule.match.destination, ctx)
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
    """*wire* with a new profile's firewall settings in the UI's first-save shape."""
    del ctx

    def change(module: dict[str, Json]) -> None:
        data = as_object(module.get("data"))
        lists = {key: data[key] for key in data if key in RULE_LISTS}
        settings = as_object(
            rebuilt(
                template("firewall_settings"),
                {key: data[key] for key in data if key not in RULE_LISTS},
            )
        )
        module["data"] = settings | {"stateful_firewall_enabled": True} | lists

    return with_module(wire, "firewall", change)
