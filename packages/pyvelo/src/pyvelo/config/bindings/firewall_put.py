"""Writes of a profile's outbound firewall rules and a new profile's settings."""

from collections.abc import Iterator, Mapping
from typing import Final

from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.firewall_get import read_rule
from pyvelo.config.bindings.helpers import as_list, as_object, rows_at
from pyvelo.config.bindings.put_helpers import (
    put_keyed,
    rebuilt,
    segment_entry,
    stamped,
    with_module,
)
from pyvelo.config.bindings.rules_put import group_refs, write_destination
from pyvelo.config.model.profile import FirewallRule
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json
from pyvelo.wire import template

RULE_LISTS: Final = frozenset({"segments", "inbound", "inboundV6"})


def _name(row: dict[str, Json]) -> str | None:
    name = row.get("name")
    return name if isinstance(name, str) else None


def _patch(row: dict[str, Json], rule: FirewallRule, ctx: Desired) -> None:
    row["name"] = rule.name
    row["action"] = as_object(row.get("action")) | {"allow_or_deny": rule.action}
    match = as_object(row.get("match"))
    write_destination(match, rule.match.destination, ctx)
    row["match"] = match


def _stamp(rule: FirewallRule, ctx: Desired) -> dict[str, Json]:
    row = stamped("firewall_rule")
    row.pop("ruleLogicalId", None)
    _patch(row, rule, ctx)
    return row


def _groups(data: dict[str, Json], ctx: Desired) -> Iterator[str]:
    for entry in as_list(data.get("segments")):
        for row in rows_at(entry, "outbound"):
            group = as_object(row.get("match")).get("dAddressGroup")
            if group is None:
                continue
            name = ctx.names.address_groups.get(str(group))
            if name is None:
                raise PutError(f"no address group has logicalId {group!r}")
            yield name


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
                    _name,
                    lambda row, rule: read_rule(row, ctx.names) == rule,
                    lambda row, rule: _patch(row, rule, ctx),
                    lambda _, rule: _stamp(rule, ctx),
                    ordered=True,
                )
            )
        group_refs(module, _groups(data, ctx), ctx)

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
