from typing import cast

import pytest
from pyvelo.engine.contracts import plan_row
from pyvelo.engine.document import (
    Context,
    named,
    plan_edits,
    read_document,
)
from pyvelo.engine.json import Json, copy_json, is_dict
from pyvelo.engine.places import Scope

from .backhaul_support import GW, NSD_NAMES, VE, context
from .document_support import (
    EDGE_QOS,
    PROFILE_QOS,
    QOS,
    ROUTES,
    profile_for,
    qos,
    rules_of,
)
from .test_backhaul import CLOUD_SS, HUBS, WEB_SS, at, broken, web
from .test_backhaul import says_and_changes as says_target
from .test_nsd import says_and_changes as says_nsd

SCOPES = [PROFILE_QOS, EDGE_QOS]
DUMP: dict[str, Json] = {
    "name": None,
    "logicalId": None,
    "bypassGateway": False,
    "backhaulEdgesAutoSelection": False,
}
NETWORK_SERVICES: list[Json] = ["direct", "multipath", HUBS, CLOUD_SS, WEB_SS]
CHOICES: list[Json] = [*NETWORK_SERVICES, "gw", "ve"]
NSDS = {"gw": GW, "ve": VE}


def ctx(scope: Scope) -> Context:
    return context(scope, NSD_NAMES)


def body_of(choice: Json, *, leaving_nsd: bool) -> dict[str, Json]:
    if isinstance(choice, str) and choice in NSDS:
        family = {"ipVersion": "IPv4"} if choice == "ve" else {}
        return {"match": {"nsd": choice, **family}}
    match: dict[str, Json] = {}
    if not isinstance(choice, str):
        match["destination"] = "internet"
    if choice in (CLOUD_SS, WEB_SS):
        match["ipVersion"] = "IPv4"
    if leaving_nsd:
        match = {"dip": "any", "dipV6": "any", "destination": "any", **match}
    return (
        {"match": match, "network_service": choice}
        if match
        else {"network_service": choice}
    )


def added(scope: Scope, choice: Json) -> dict[str, Json]:
    body = body_of(choice, leaving_nsd=False)
    match = cast("dict[str, Json]", body.pop("match", {}))
    document = web({"_op": "add", "match": {"appid": 5, **match}, **body})
    (rule,) = rules_of(read_document(QOS, document, qos(), ctx=ctx(scope)).value)
    assert is_dict(rule)
    return rule


def dumped(rule: dict[str, Json]) -> dict[str, Json]:
    held = copy_json(rule)
    for route in ROUTES:
        action = at(held, f"action.{route}")
        assert is_dict(action)
        cfg = action.get("routeCfg")
        action["routeCfg"] = {**DUMP, **(cfg if is_dict(cfg) else {})}
    return held


def switched(scope: Scope, first: Json, then: Json) -> dict[str, Json]:
    held = added(scope, first)
    leaving = isinstance(first, str) and first in NSDS
    document = web(body_of(then, leaving_nsd=leaving))
    plan = plan_row("QOS", qos(held), document, ctx(scope))
    assert plan.changed
    (rule,) = rules_of(plan.payload)
    assert is_dict(rule)
    return rule


def held_as(scope: Scope, rule: dict[str, Json], choice: Json) -> tuple[bool, bool]:
    if isinstance(choice, str) and choice in NSDS:
        return says_nsd(scope, rule, NSDS[choice])
    return says_target(scope, rule, choice)


def reads_back(scope: Scope, rule: dict[str, Json]) -> bool:
    held = qos({**rule, "name": "Web"})
    ctx = Context(scope, profile=profile_for(scope))
    reading = read_document(
        QOS,
        named(QOS, held, scope, profile=ctx.profile),
        held,
        ctx=ctx,
    )
    return plan_edits(QOS, held, reading, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("choice", CHOICES)
def test_a_rule_in_the_old_pipelines_dump_form_exports_as_its_choice(
    scope: Scope, choice: Json
) -> None:
    rule = dumped(added(scope, choice))
    assert held_as(scope, rule, choice) == (True, True)
    assert reads_back(scope, rule)


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("first", "then"), [(a, b) for a in CHOICES for b in CHOICES if a != b]
)
def test_the_rule_a_switch_writes_exports_as_the_choice_it_was_given(
    scope: Scope, first: Json, then: Json
) -> None:
    rule = switched(scope, first, then)
    assert held_as(scope, rule, then) == (True, True)
    assert reads_back(scope, rule)


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("first", "then", "route", "left"),
    [
        (CLOUD_SS, "direct", "edge2CloudRouteAction", {"bypassGateway": False}),
        (
            HUBS,
            "direct",
            "edge2CloudRouteAction",
            {"bypassGateway": False, "backhaulEdgesAutoSelection": False},
        ),
        ("gw", "direct", "edge2DataCenterRouteAction", {}),
        (CLOUD_SS, "gw", "edge2CloudRouteAction", {"bypassGateway": False}),
    ],
)
def test_a_switch_leaves_only_default_keys_where_its_row_clears(
    scope: Scope, first: Json, then: Json, route: str, left: Json
) -> None:
    rule = switched(scope, first, then)
    assert at(rule, f"action.{route}.routeCfg") == left
    assert held_as(scope, rule, then) == (True, True)


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    "damage",
    [{"backhaulEdges": []}, {"logicalId": None}, {"extra": 1}],
)
def test_a_dumped_target_with_a_key_off_its_default_is_exported_as_fields(
    scope: Scope, damage: dict[str, Json | None]
) -> None:
    rule = dumped(broken(scope, CLOUD_SS, damage))
    cfg = at(rule, "action.edge2CloudRouteAction.routeCfg")
    assert is_dict(cfg)
    if damage == {"logicalId": None}:
        assert cfg["logicalId"] is None
    assert held_as(scope, rule, CLOUD_SS) == (False, False)
    (shown,) = rules_of(
        named(QOS, qos({**rule, "name": "Web"}), scope, profile=profile_for(scope))
    )
    assert is_dict(shown)
    assert "network_service" not in shown
