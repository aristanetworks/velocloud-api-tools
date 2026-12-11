import pytest
from pyvelo.engine.annotations import DEAD_FIELD
from pyvelo.engine.contracts import plan_row
from pyvelo.engine.document import DocumentError, named
from pyvelo.engine.json import Json, copy_json, is_dict
from pyvelo.engine.places import Scope

from .document_support import (
    EDGE_QOS,
    PROFILE_QOS,
    QOS,
    profile_for,
    qos,
    rules_of,
    stored,
)
from .test_nsd import CENTER, at, ctx_of, web


def _route_cfg(rule: Json) -> dict[str, Json]:
    center = at(rule, CENTER)
    assert is_dict(center)
    config = center["routeCfg"]
    assert is_dict(config)
    return config


def _held(scope: Scope) -> dict[str, Json]:
    rule = copy_json(stored(scope))
    _route_cfg(rule)["bypassGateway"] = True
    return rule


@pytest.mark.parametrize("scope", [PROFILE_QOS, EDGE_QOS])
def test_a_dead_bypass_gateway_is_kept_and_never_shown(scope: Scope) -> None:
    held = qos(_held(scope))
    (shown,) = rules_of(named(QOS, held, scope, profile=profile_for(scope)))
    assert "bypassGateway" not in str(shown)
    assert "bypass_gateway" not in str(shown)
    plan = plan_row("QOS", held, web({"match": {"appid": 6}}), ctx_of(scope))
    assert plan.edits
    (sent,) = rules_of(plan.payload)
    assert _route_cfg(sent)["bypassGateway"] is True


@pytest.mark.parametrize("scope", [PROFILE_QOS, EDGE_QOS])
def test_a_stated_bypass_gateway_is_refused_as_dead(scope: Scope) -> None:
    held = qos(_held(scope))
    body: Json = {
        "match": {"appid": 6},
        "action": {
            "edge2DataCenterRouteAction": {"routeCfg": {"bypassGateway": False}}
        },
    }
    with pytest.raises(DocumentError) as raised:
        plan_row("QOS", held, web(body), ctx_of(scope))
    assert raised.value.rule == "dead_field"
    assert raised.value.data["why"] == DEAD_FIELD
