"""Writes of a profile's business policy rules and its default rules' actions."""

from collections.abc import Callable, Mapping
from typing import Final

from pyvelo.core.json import ABSENT, Json, copy_json, is_dict, json_pairs, merged
from pyvelo.manage.bindings.backhaul_refs import backhaul_refs
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.business_policy_get import (
    POLICY_IPV6,
    conditional_backhaul,
    read_default,
    read_rule,
)
from pyvelo.manage.bindings.desired import Desired, PutError
from pyvelo.manage.bindings.helpers import (
    as_list,
    as_object,
    rows_at,
    segments_where,
)
from pyvelo.manage.bindings.policy_action_get import ActionParts, Place
from pyvelo.manage.bindings.policy_action_put import write_action
from pyvelo.manage.bindings.put_helpers import (
    put_keyed,
    segment_entry,
    stamped,
    with_module,
)
from pyvelo.manage.bindings.rules_put import (
    group_refs,
    rule_name,
    write_ip_version,
    write_traffic,
)
from pyvelo.manage.model.common import ANY_NUMBER
from pyvelo.manage.model.policy import (
    BusinessPolicyRule,
    DefaultRuleAction,
    DefaultRuleName,
    PolicyAction,
    PolicyMatch,
)
from pyvelo.manage.snapshot import RULE_LISTS, ProfileWire


def _rule_action() -> dict[str, Json]:
    return as_object(stamped("business_policy_rule").get("action"))


_RULE_ACTIONS: Final[Mapping[str, Callable[[], dict[str, Json]]]] = {
    "rules": _rule_action,
    "defaults": lambda: stamped("default_rule_action"),
}
"""The action whose key set an edited rule gets, per list of rules."""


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
    existing: Json,
    model: Mapping[str, Json],
    action: DefaultRuleAction,
    place: Place,
    ctx: Desired,
) -> dict[str, Json]:
    found = merged(existing, model, only_base_keys=True) if is_dict(existing) else {}
    scope = action.scope if isinstance(action, PolicyAction) else None
    write_action(found, scope, _parts(action), place, ctx)
    return found


def _class_id(wanted: PolicyMatch, app_id: int, ctx: Desired, *, new: bool) -> int:
    """The stated category; else a saved application rule's own category, else -1."""
    if wanted.category is not None:
        return ctx.category(wanted.category)
    if new or wanted.application is None:
        return ANY_NUMBER
    return ctx.application_categories.get(app_id, ANY_NUMBER)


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
    match = as_object(row.get("match"))
    app_id = (
        ANY_NUMBER
        if wanted.application is None
        else ctx.application(wanted.application)
    )
    match["appid"] = app_id
    match["classid"] = _class_id(wanted, app_id, ctx, new=new)
    write_traffic(label, match, wanted, ctx, null_unset_group=False)
    write_ip_version(match, action, POLICY_IPV6, ipv4=wanted.ip_version == "ipv4")
    row["match"] = match


def _patch(
    row: dict[str, Json],
    rule: BusinessPolicyRule,
    place: Place,
    ctx: Desired,
    *,
    new: bool = False,
) -> None:
    action = _action(
        row.get("action"), _RULE_ACTIONS["rules"](), rule.action, place, ctx
    )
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
            entry[RULE_LISTS["QOS"]] = _write_rules(
                rows_at(entry, RULE_LISTS["QOS"]), rules, _place(wire, segment), ctx
            )
        group_refs(module, ctx)
        backhaul_refs(wire, module)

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
    model = _RULE_ACTIONS["defaults"]()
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
        backhaul_refs(wire, module)

    return with_module(wire, "QOS", change)


def rule_keys_added(
    held: dict[str, Json], built: dict[str, Json]
) -> tuple[tuple[str, ...], ...]:
    """The action keys the rules *built* changes lack in *held*, each named once."""
    found: dict[tuple[str, ...], None] = {}
    models = {rules: model() for rules, model in _RULE_ACTIONS.items()}
    for old, new in zip(
        rows_at(held, "segments"), rows_at(built, "segments"), strict=False
    ):
        for rules, model in models.items():
            before = {rule_name(row): row for row in rows_at(old, rules)}
            for row in rows_at(new, rules):
                was = before.get(rule_name(row))
                if was is not None and was != row:
                    found |= dict.fromkeys(
                        (rules, "action", *map(str, path))
                        for path, _, stored in json_pairs(model, was.get("action"))
                        if stored is ABSENT
                    )
    return tuple(found)
