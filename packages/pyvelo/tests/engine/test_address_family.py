import uuid
from typing import cast

import pytest
from pyvelo.core.identity import NetworkServiceIdentity
from pyvelo.engine.contracts import plan_row
from pyvelo.engine.document import Context, DocumentError
from pyvelo.engine.json import Json, copy_json, is_dict
from pyvelo.engine.places import Scope

from .backhaul_support import CSS, GW, NSD_NAMES, VE, Names, context
from .document_support import qos, rules_of, stored
from .test_backhaul import CLOUD_SS, SCOPES, WEB_SS, at, reading_of, web

CSS6 = NetworkServiceIdentity(
    "zs6", uuid.UUID(int=0xC6), 31, "cloudSecurityService", "IPv6"
)
VE6 = NetworkServiceIdentity(
    "ve6", uuid.UUID(int=0xD6), 32, "nvsViaEdgeService", "IPv6"
)
FAMILY_NAMES = Names(*NSD_NAMES.known, CSS6, VE6)
CSS6_SS: Json = {"backhaul": {"cloud_security_service": "zs6"}}
INTERNET: dict[str, Json] = {"destination": "internet"}


def ctx(scope: Scope) -> Context:
    return context(scope, FAMILY_NAMES)


def read(
    scope: Scope, held: dict[str, Json] | None, body: dict[str, Json]
) -> dict[str, Json]:
    (rule,) = rules_of(reading_of(scope, held, body, ctx(scope)).value)
    assert is_dict(rule)
    return rule


def refused(
    scope: Scope, held: dict[str, Json] | None, body: dict[str, Json]
) -> tuple[str, dict[str, Json]]:
    with pytest.raises(DocumentError) as caught:
        _ = read(scope, held, body)
    return caught.value.rule, dict(caught.value.data)


def sent(scope: Scope, held: dict[str, Json], body: dict[str, Json]) -> Json:
    plan = plan_row("QOS", qos(held), web(body), ctx(scope))
    assert plan.changed
    (rule,) = rules_of(plan.payload)
    return rule


def with_family(rule: dict[str, Json], family: str) -> dict[str, Json]:
    held = copy_json(rule)
    cast("dict[str, Json]", held["match"])["ipVersion"] = family
    return held


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("value", "family"), [(CLOUD_SS, "IPv4"), (CSS6_SS, "IPv6"), (WEB_SS, "IPv4")]
)
def test_an_added_target_rule_takes_its_family_from_the_service(
    scope: Scope, value: Json, family: str
) -> None:
    rule = read(scope, None, {"network_service": value})
    assert at(rule, "match.ipVersion") == family
    dropped = "dipV6" if family == "IPv4" else "dip"
    assert dropped not in cast("dict[str, Json]", rule["match"])


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(("name", "family"), [("ve", "IPv4"), ("ve6", "IPv6")])
def test_an_added_via_edge_rule_takes_its_family_and_marks_that_key(
    scope: Scope, name: str, family: str
) -> None:
    rule = read(scope, None, {"match": {"nsd": name}})
    assert at(rule, "match.ipVersion") == family
    nsd = VE if name == "ve" else VE6
    marked, other = ("dip", "dipV6") if family == "IPv4" else ("dipV6", "dip")
    assert at(rule, f"match.{marked}") == f"dc:{nsd.logical_id}"
    assert other not in cast("dict[str, Json]", rule["match"])


@pytest.mark.parametrize("scope", SCOPES)
def test_an_added_via_gateway_rule_stays_mixed(scope: Scope) -> None:
    rule = read(scope, None, {"match": {"nsd": "gw"}})
    assert at(rule, "match.ipVersion") == "IPv4v6"


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("body", "data"),
    [
        (
            {"match": {"ipVersion": "IPv4v6"}, "network_service": CLOUD_SS},
            {"choice": "network_service", "value": "backhaul", "family": "IPv4"},
        ),
        (
            {"match": {"ipVersion": "IPv4"}, "network_service": CSS6_SS},
            {"choice": "network_service", "value": "backhaul", "family": "IPv6"},
        ),
        (
            {"match": {"ipVersion": "IPv6"}, "network_service": WEB_SS},
            {"choice": "network_service", "value": "backhaul", "family": "IPv4"},
        ),
        (
            {"match": {"ipVersion": "IPv4", "nsd": "ve6"}},
            {"choice": "nsd", "value": "ve6", "family": "IPv6"},
        ),
        (
            {"match": {"ipVersion": "IPv4v6", "nsd": "ve"}},
            {"choice": "nsd", "value": "ve", "family": "IPv4"},
        ),
    ],
)
def test_a_stated_family_that_does_not_fit_is_unsupported(
    scope: Scope, body: dict[str, Json], data: dict[str, Json]
) -> None:
    assert refused(scope, None, body) == ("choice_unsupported", data)


@pytest.mark.parametrize("scope", SCOPES)
def test_a_target_on_a_stored_mixed_rule_is_unsupported(scope: Scope) -> None:
    held = stored(scope, network_service="direct")
    body: dict[str, Json] = {"match": INTERNET, "network_service": CLOUD_SS}
    rule, data = refused(scope, held, body)
    assert (rule, data["family"]) == ("choice_unsupported", "IPv4")
    assert refused(scope, held, {"match": {"nsd": "ve"}})[0] == "choice_unsupported"


@pytest.mark.parametrize("scope", SCOPES)
def test_a_target_on_a_stored_mixed_rule_with_its_family_stated_is_sent(
    scope: Scope,
) -> None:
    held = stored(scope, network_service="direct")
    body: dict[str, Json] = {
        "match": {**INTERNET, "ipVersion": "IPv4"},
        "network_service": CLOUD_SS,
    }
    rule = sent(scope, held, body)
    assert at(rule, "match.ipVersion") == "IPv4"
    assert at(rule, "action.edge2CloudRouteAction.routeCfg.logicalId") == str(
        CSS.logical_id
    )


def mixed_css_rule(scope: Scope) -> dict[str, Json]:
    return with_family(read(scope, None, {"network_service": CLOUD_SS}), "IPv4v6")


@pytest.mark.parametrize("scope", SCOPES)
def test_a_stored_rule_of_another_family_is_not_refused_when_the_target_stays(
    scope: Scope,
) -> None:
    held = mixed_css_rule(scope)
    rule = sent(scope, held, {"priority": "high"})
    assert at(rule, "match.ipVersion") == "IPv4v6"
    assert at(rule, "action.QoS.txScheduler.priority") == "high"
    assert read(scope, held, {"network_service": CLOUD_SS}) == held


@pytest.mark.parametrize("scope", SCOPES)
def test_a_family_change_beside_the_held_target_is_unsupported(scope: Scope) -> None:
    held = read(scope, None, {"network_service": CLOUD_SS})
    body: dict[str, Json] = {
        "match": {"ipVersion": "IPv6"},
        "network_service": CLOUD_SS,
    }
    assert refused(scope, held, body) == (
        "choice_unsupported",
        {"choice": "network_service", "value": "backhaul", "family": "IPv4"},
    )


@pytest.mark.parametrize("scope", SCOPES)
def test_a_via_gateway_nsd_takes_any_family(scope: Scope) -> None:
    held = stored(scope, network_service="direct")
    for family in ("IPv4", "IPv6", "IPv4v6"):
        rule = sent(scope, held, {"match": {"nsd": GW.name, "ipVersion": family}})
        assert at(rule, "match.ipVersion") == family


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("added", "family", "data"),
    [
        (
            {"network_service": WEB_SS},
            "IPv6",
            {"choice": "network_service", "value": "backhaul", "family": "IPv4"},
        ),
        (
            {"network_service": CLOUD_SS},
            "IPv4v6",
            {"choice": "network_service", "value": "backhaul", "family": "IPv4"},
        ),
        (
            {"match": {"nsd": "ve"}},
            "IPv6",
            {"choice": "nsd", "value": "ve", "family": "IPv4"},
        ),
    ],
)
def test_a_stated_family_is_checked_against_the_held_target(
    scope: Scope, added: dict[str, Json], family: str, data: dict[str, Json]
) -> None:
    held = read(scope, None, added)
    body: dict[str, Json] = {"match": {"ipVersion": family}}
    assert refused(scope, held, body) == ("choice_unsupported", data)
    assert refused(scope, held, {**body, "priority": "low"}) == (
        "choice_unsupported",
        data,
    )


@pytest.mark.parametrize("scope", SCOPES)
def test_a_stated_family_the_held_target_takes_is_sent(scope: Scope) -> None:
    held = with_family(read(scope, None, {"network_service": CLOUD_SS}), "IPv4v6")
    rule = sent(scope, held, {"match": {"ipVersion": "IPv4"}})
    assert at(rule, "match.ipVersion") == "IPv4"
    assert at(rule, "action.edge2CloudRouteAction.routeCfg.logicalId") == str(
        CSS.logical_id
    )


@pytest.mark.parametrize("scope", SCOPES)
def test_a_stated_family_over_a_held_service_target_needs_names(scope: Scope) -> None:
    held = read(scope, None, {"network_service": CLOUD_SS})
    with pytest.raises(DocumentError) as caught:
        _ = reading_of(scope, held, {"match": {"ipVersion": "IPv6"}}, Context(scope))
    assert caught.value.rule == "names"
