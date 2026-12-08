import pytest
from pyvelo.engine.json import ABSENT, Json
from pyvelo.engine.paths import Path
from pyvelo.engine.validate import judge, violations

from .document_support import PROFILE_QOS, QOS, built_rule, qos

RULE = "backhaul_edges_on_cloud_action_only"
UNIT = Path(())
HUB: Json = {
    "type": "edgeHub",
    "logicalId": "6b8d1f7e-0000-4000-8000-000000000001",
    "edgeLogicalId": "6b8d1f7e-0000-4000-8000-000000000002",
    "edgeId": 7,
    "name": "H1",
}


def _with_hub(route: str) -> Json:
    given: dict[str, Json] = {
        "name": "Web",
        "match": {"appid": 5},
        "action": {route: {"routeCfg": {"backhaulEdges": [HUB]}}},
    }
    return qos(built_rule(given))


def _broken(document: Json) -> list[str]:
    found = violations(QOS, document, PROFILE_QOS, stored=ABSENT)
    return [v.rule for v in found if v.rule == RULE]


@pytest.mark.parametrize(
    "route", ["edge2DataCenterRouteAction", "edge2EdgeRouteAction"]
)
def test_backhaul_edges_outside_the_cloud_action_are_refused(route: str) -> None:
    document = _with_hub(route)
    found = violations(QOS, document, PROFILE_QOS, stored=ABSENT)
    (broken,) = [v for v in found if v.rule == RULE]
    assert "cloud route action only" in str(broken.data["why"])
    assert [f.severity for f in judge(UNIT, (), found) if f.rule == RULE] == ["refusal"]


def test_backhaul_edges_on_the_cloud_action_are_accepted() -> None:
    assert _broken(_with_hub("edge2CloudRouteAction")) == []


def test_stored_backhaul_edges_outside_the_cloud_action_are_kept_with_a_warning() -> (
    None
):
    document = _with_hub("edge2DataCenterRouteAction")
    stored = violations(QOS, document, PROFILE_QOS, stored=ABSENT)
    found = judge(UNIT, stored, violations(QOS, document, PROFILE_QOS, stored=ABSENT))
    assert [f.severity for f in found if f.rule == RULE] == ["warning"]
