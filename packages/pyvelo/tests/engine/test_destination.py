from typing import cast

import pytest
from pyvelo.engine.contracts import plan_row
from pyvelo.engine.diff import diff
from pyvelo.engine.document import (
    Context,
    compose,
    named,
    plan_edits,
    read_document,
    target,
)
from pyvelo.engine.grammar import parse, unparse
from pyvelo.engine.json import Json, copy_json, is_dict
from pyvelo.engine.paths import FieldStep
from pyvelo.engine.places import Scope

from .backhaul_support import GW, context
from .document_support import QOS, qos, rules_of, stored
from .test_backhaul import (
    HUBS,
    SCOPES,
    at,
    read_rule,
    reading_of,
    refusal,
    web,
)
from .test_nsd import ctx_of, stored_nsd

ROUTE_TYPES = {"any": "edge2Any", "internet": "edge2Cloud", "edge": "edge2Edge"}


def to(destination: str, **more: Json) -> dict[str, Json]:
    match = cast("dict[str, Json]", more.pop("match", {}))
    return {"match": {"destination": destination, **match}, **more}


def internet_direct(scope: Scope) -> dict[str, Json]:
    return read_rule(scope, None, to("internet", network_service="direct"))


def with_route_type(rule: dict[str, Json], route_type: str) -> dict[str, Json]:
    held = copy_json(rule)
    cast("dict[str, Json]", held["action"])["routeType"] = route_type
    return held


def shown_rule(scope: Scope, rule: dict[str, Json]) -> dict[str, Json]:
    (shown,) = rules_of(named(QOS, qos(rule), scope))
    assert is_dict(shown)
    return shown


def sent_rule(scope: Scope, rule: dict[str, Json], body: dict[str, Json]) -> Json:
    plan = plan_row("QOS", qos(rule), web(body), context(scope))
    assert plan.changed
    (sent,) = rules_of(plan.payload)
    return sent


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(("destination", "route_type"), ROUTE_TYPES.items())
def test_a_destination_writes_its_route_type(
    scope: Scope, destination: str, route_type: str
) -> None:
    rule = read_rule(scope, None, to(destination, network_service="multipath"))
    assert at(rule, "action.routeType") == route_type
    held = stored(scope, network_service="direct")
    sent = sent_rule(scope, held, to(destination, network_service="multipath"))
    assert at(sent, "action.routeType") == route_type


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("service", ["direct", "multipath"])
def test_direct_and_multipath_keep_the_stored_route_type(
    scope: Scope, service: str
) -> None:
    other = "multipath" if service == "direct" else "direct"
    held = with_route_type(stored(scope, network_service=other), "edge2Cloud")
    sent = sent_rule(scope, held, {"network_service": service})
    assert at(sent, "action.routeType") == "edge2Cloud"


@pytest.mark.parametrize("scope", SCOPES)
def test_an_added_rule_with_no_destination_keeps_the_template_route_type(
    scope: Scope,
) -> None:
    rule = read_rule(scope, None, {"network_service": "direct"})
    assert at(rule, "action.routeType") == "edge2Any"


@pytest.mark.parametrize("scope", SCOPES)
def test_a_destination_beside_nsd_is_refused(scope: Scope) -> None:
    body: dict[str, Json] = {"match": {"nsd": "gw", "destination": "any"}}
    found = refusal(scope, None, body, ctx_of(scope))
    assert (found.rule, found.data) == (
        "choice_and_field",
        {"choice": "nsd", "field": "destination"},
    )


@pytest.mark.parametrize("scope", SCOPES)
def test_a_destination_beside_a_stated_route_type_is_refused(scope: Scope) -> None:
    body = to("any", action={"routeType": "edge2Cloud"})
    for held in (None, stored(scope, network_service="direct")):
        found = refusal(scope, held, body)
        assert (found.rule, found.data) == (
            "choice_and_field",
            {"choice": "destination", "field": "action.routeType"},
        )
        assert found.path.steps[-2:] == (
            FieldStep("match"),
            FieldStep("destination"),
        )


@pytest.mark.parametrize("scope", SCOPES)
def test_an_unknown_destination_is_unsupported(scope: Scope) -> None:
    found = refusal(scope, None, to("moon"))
    assert (found.rule, found.data) == (
        "choice_unsupported",
        {"choice": "destination", "value": "moon"},
    )


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(("destination", "route_type"), ROUTE_TYPES.items())
def test_the_export_states_the_destination_and_reads_back_offline(
    scope: Scope, destination: str, route_type: str
) -> None:
    rule = with_route_type(stored(scope, network_service="multipath"), route_type)
    shown = shown_rule(scope, rule)
    assert at(shown, "match.destination") == destination
    assert at(shown, "action.route_type") is None
    assert shown["network_service"] == "multipath"
    held = qos(rule)
    reading = read_document(QOS, named(QOS, held, scope), held, ctx=Context(scope))
    assert plan_edits(QOS, held, reading, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_an_internet_direct_rule_exports_both_choices(scope: Scope) -> None:
    shown = shown_rule(scope, internet_direct(scope))
    assert at(shown, "match.destination") == "internet"
    assert shown["network_service"] == "direct"


@pytest.mark.parametrize("scope", SCOPES)
def test_backhaul_on_an_any_rule_is_unsupported_naming_the_destination(
    scope: Scope,
) -> None:
    held = stored(scope, network_service="direct")
    bodies: list[dict[str, Json]] = [
        {"network_service": HUBS},
        to("any", network_service=HUBS),
        {"network_service": HUBS, "action": {"routeType": "edge2Any"}},
    ]
    for body in bodies:
        found = refusal(scope, held, body)
        assert (found.rule, found.data) == (
            "choice_unsupported",
            {
                "choice": "network_service",
                "value": "backhaul",
                "destination": ["internet"],
            },
        )
    found = refusal(scope, None, to("edge", network_service=HUBS))
    assert found.data["destination"] == ["internet"]


@pytest.mark.parametrize("scope", SCOPES)
def test_backhaul_beside_a_stated_internet_route_type_is_accepted(
    scope: Scope,
) -> None:
    held = stored(scope, network_service="direct")
    body: dict[str, Json] = {
        "network_service": HUBS,
        "action": {"routeType": "edge2Cloud"},
    }
    sent = sent_rule(scope, held, body)
    assert at(sent, "action.routeType") == "edge2Cloud"
    assert at(sent, "action.edge2CloudRouteAction.routePolicy") == "backhaul"


@pytest.mark.parametrize("scope", SCOPES)
def test_an_added_backhaul_rule_with_no_destination_gets_internet(
    scope: Scope,
) -> None:
    rule = read_rule(scope, None, {"network_service": HUBS})
    assert at(rule, "action.routeType") == "edge2Cloud"
    assert at(shown_rule(scope, rule), "match.destination") == "internet"


@pytest.mark.parametrize("scope", SCOPES)
def test_an_any_rule_in_the_backhaul_layout_is_not_held_as_backhaul(
    scope: Scope,
) -> None:
    rule = with_route_type(
        read_rule(scope, None, {"network_service": HUBS}), "edge2Any"
    )
    shown = shown_rule(scope, rule)
    assert "network_service" not in shown
    assert at(shown, "match.destination") == "any"
    held = qos(rule)
    reading = read_document(QOS, named(QOS, held, scope), held, ctx=Context(scope))
    assert plan_edits(QOS, held, reading, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_direct_on_an_edge_destination_is_unsupported(scope: Scope) -> None:
    found = refusal(scope, None, to("edge", network_service="direct"))
    assert (found.rule, found.data) == (
        "choice_unsupported",
        {
            "choice": "network_service",
            "value": "direct",
            "destination": ["any", "internet"],
        },
    )
    held = with_route_type(stored(scope, network_service="multipath"), "edge2Edge")
    assert refusal(scope, held, {"network_service": "direct"}).rule == (
        "choice_unsupported"
    )


@pytest.mark.parametrize("scope", SCOPES)
def test_multipath_on_an_edge_destination_is_accepted(scope: Scope) -> None:
    rule = read_rule(scope, None, to("edge", network_service="multipath"))
    assert at(rule, "action.routeType") == "edge2Edge"
    assert at(rule, "action.edge2CloudRouteAction.routePolicy") == "gateway"


@pytest.mark.parametrize("scope", SCOPES)
def test_a_stored_edge_rule_in_the_direct_layout_exports_as_fields(
    scope: Scope,
) -> None:
    rule = with_route_type(stored(scope, network_service="direct"), "edge2Edge")
    shown = shown_rule(scope, rule)
    assert "network_service" not in shown
    assert at(shown, "match.destination") == "edge"


@pytest.mark.parametrize("scope", SCOPES)
def test_a_destination_on_a_stored_nsd_rule_is_unsupported(scope: Scope) -> None:
    held = stored_nsd(scope, GW)
    found = refusal(scope, held, to("any"), ctx_of(scope))
    assert (found.rule, found.data) == (
        "choice_unsupported",
        {
            "choice": "destination",
            "value": "any",
            "address": ["match.dip", "match.dipV6"],
        },
    )


@pytest.mark.parametrize("scope", SCOPES)
def test_restating_the_held_destination_changes_nothing(scope: Scope) -> None:
    held = qos(internet_direct(scope))
    after = target(QOS, web(to("internet")), held, ctx=context(scope))
    assert diff(QOS, held, after, scope) == ()


def test_a_later_route_type_writes_an_earlier_destination_out() -> None:
    first = web(to("internet", network_service="direct"))
    later = web({"action": {"routeType": "edge2Any"}})
    composed = compose(QOS, first, later)
    assert composed == web(
        {"network_service": "direct", "action": {"routeType": "edge2Any"}}
    )


def test_a_later_destination_over_an_earlier_route_type_clears_it() -> None:
    first = web({"action": {"routeType": "edge2Any"}, "network_service": "direct"})
    composed = compose(QOS, first, web(to("internet")))
    assert composed == web(to("internet", network_service="direct"))


@pytest.mark.parametrize("scope", SCOPES)
def test_a_destination_prints_as_it_was_stated(scope: Scope) -> None:
    doc = web(to("internet", network_service="direct"))
    assert unparse(parse(QOS, doc, scope)) == doc


@pytest.mark.parametrize("scope", SCOPES)
def test_the_reading_of_a_destination_choice_is_its_route_type_field(
    scope: Scope,
) -> None:
    held = stored(scope, network_service="direct")
    chosen = reading_of(scope, held, to("internet")).value
    fields = reading_of(scope, held, {"action": {"routeType": "edge2Cloud"}}).value
    assert chosen == fields
