"""Writes of a profile's business policy rules and its default rules' actions."""

from collections.abc import Mapping
from typing import Final

from pyvelo.config.bindings.base import Unrepresentable
from pyvelo.config.bindings.business_policy_get import (
    IPV6_KEYS,
    IPV6_NAT,
    conditional_backhaul,
    read_default,
    read_rule,
)
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.helpers import (
    as_list,
    as_object,
    rows_at,
    segments_where,
)
from pyvelo.config.bindings.policy_action_get import ActionParts, Place
from pyvelo.config.bindings.policy_action_put import write_action
from pyvelo.config.bindings.put_helpers import (
    put_keyed,
    rebuilt,
    segment_entry,
    stamped,
    with_module,
)
from pyvelo.config.bindings.rules_get import rule_destination
from pyvelo.config.bindings.rules_put import (
    group_refs,
    refuse_unwritten,
    rule_name,
    write_side,
)
from pyvelo.config.model.policy import (
    BusinessPolicyRule,
    DefaultRuleAction,
    DefaultRuleName,
    PolicyAction,
    PolicyMatch,
)
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json, copy_json, is_dict
from pyvelo.wire import template

_WRITTEN: Final = ("application", "category", "destination", "ip_version")


def _place(wire: ProfileWire, segment: str) -> Place:
    found = segments_where(wire, "deviceSettings", conditional_backhaul)
    if isinstance(found, Unrepresentable):
        raise PutError(found.reason)
    return Place(wire, segment, segment in found)


def _parts(action: DefaultRuleAction) -> ActionParts:
    return ActionParts(
        priority=action.priority,
        service_class=action.service_class,
        routes=action.routes,
        backhaul_hubs=action.backhaul_hubs,
        steering=action.steering,
    )


def _action(
    existing: Json, model: Json, action: DefaultRuleAction, place: Place, ctx: Desired
) -> dict[str, Json]:
    found = as_object(rebuilt(model, existing))
    scope = action.scope if isinstance(action, PolicyAction) else None
    write_action(found, scope, _parts(action), place, ctx)
    return found


def _class_id(wanted: PolicyMatch, app_id: int, ctx: Desired, *, new: bool) -> int:
    """The stated category; else a saved application rule's own category, else -1."""
    if wanted.category is not None:
        return ctx.category(wanted.category)
    if new or wanted.application is None:
        return -1
    return ctx.application_categories.get(app_id, -1)


def _write_match(
    row: dict[str, Json],
    action: dict[str, Json],
    rule: BusinessPolicyRule,
    ctx: Desired,
    *,
    new: bool,
) -> None:
    wanted = rule.match
    label = f"business policy rule {rule.name!r}"
    refuse_unwritten(label, wanted, written=_WRITTEN)
    match = as_object(row.get("match"))
    app_id = -1 if wanted.application is None else ctx.application(wanted.application)
    match["appid"] = app_id
    match["classid"] = _class_id(wanted, app_id, ctx, new=new)
    if rule_destination(label, match, ctx.names) != wanted.destination:
        write_side(
            match, "destination", wanted.destination, ctx, null_unset_group=False
        )
    if wanted.ip_version == "both":
        match |= {"ipVersion": "IPv4v6", "dipV6": "any", "sipV6": "any"}
    else:
        match["ipVersion"] = "IPv4"
        for key in IPV6_KEYS:
            match.pop(key, None)
        action.pop(IPV6_NAT, None)
    row["match"] = match


def _patch(
    row: dict[str, Json],
    rule: BusinessPolicyRule,
    place: Place,
    ctx: Desired,
    *,
    new: bool = False,
) -> None:
    model = as_object(template("business_policy_rule")).get("action")
    action = _action(row.get("action"), model, rule.action, place, ctx)
    _write_match(row, action, rule, ctx, new=new)
    row |= {"name": rule.name, "action": action}


def _stamp(rule: BusinessPolicyRule, place: Place, ctx: Desired) -> dict[str, Json]:
    row = stamped("business_policy_rule")
    row.pop("ruleLogicalId", None)
    _patch(row, rule, place, ctx, new=True)
    return row


def _write_rules(
    rows: list[dict[str, Json]],
    rules: tuple[BusinessPolicyRule, ...],
    place: Place,
    ctx: Desired,
) -> list[Json]:
    return list(
        put_keyed(
            rows,
            [(rule.name, rule) for rule in rules],
            rule_name,
            lambda row, rule: read_rule(row, ctx.names, place) == rule,
            lambda row, rule: _patch(row, rule, place, ctx),
            lambda _, rule: _stamp(rule, place, ctx),
            ordered=True,
        )
    )


def put_business_policy(
    wire: ProfileWire,
    value: Mapping[str, tuple[BusinessPolicyRule, ...]],
    ctx: Desired,
) -> ProfileWire:
    """*wire* with the rules of each segment named made *value*, in order."""

    def change(module: dict[str, Json]) -> None:
        data = as_object(module.get("data"))
        for segment, rules in value.items():
            entry = segment_entry(data, segment, "QOS")
            entry["rules"] = _write_rules(
                rows_at(entry, "rules"), rules, _place(wire, segment), ctx
            )
        group_refs(module, ctx)

    return with_module(wire, "QOS", change)


def _write_defaults(
    rows: list[Json],
    actions: Mapping[DefaultRuleName, DefaultRuleAction],
    place: Place,
    ctx: Desired,
) -> list[Json]:
    at = {row.get("name"): i for i, row in enumerate(rows) if is_dict(row)}
    if missing := [name for name in actions if name not in at]:
        raise PutError(f"segment {place.segment!r} has no {', '.join(missing)}")
    model = template("default_rule_action")
    written = list(rows)
    for name, action in actions.items():
        row = as_object(rows[at[name]])
        if read_default(name, row, ctx.names, place) != action:
            changed = copy_json(row)
            changed["action"] = _action(row.get("action"), model, action, place, ctx)
            written[at[name]] = changed
    return written


def put_default_rules(
    wire: ProfileWire,
    value: Mapping[str, dict[DefaultRuleName, DefaultRuleAction]],
    ctx: Desired,
) -> ProfileWire:
    """*wire* with the default rules' actions of each segment named made *value*."""

    def change(module: dict[str, Json]) -> None:
        data = as_object(module.get("data"))
        for segment, actions in value.items():
            entry = segment_entry(data, segment, "QOS")
            place = _place(wire, segment)
            entry["defaults"] = _write_defaults(
                as_list(entry.get("defaults")), actions, place, ctx
            )

    return with_module(wire, "QOS", change)
