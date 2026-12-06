from typing import Final

import pytest
from pyvelo.engine import schema
from pyvelo.engine.checks import Broken
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json, is_dict
from pyvelo.engine.objects import ObjectPlan
from pyvelo.engine.records import Context
from pyvelo.engine.save import ConfigurationPart, plan_save

DS: Final = "deviceSettings"
PROFILE: Final = 10
EDGE: Final = 20


def composed_sample(value: Json) -> Broken:
    lan = value.get("lan") if is_dict(value) else None
    if is_dict(lan) and lan.get("networks"):
        return (("composed_sample", {"why": "Remove the inherited network."}),)
    return ()


@pytest.fixture(autouse=True)
def sample_check(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(schema, "COMPOSED_EDGE_CHECKS", (composed_sample,))


def _units(raw: Json) -> dict[str, Unit]:
    return {DS: Unit(DS, 1, 1, raw, {})}


def _lan() -> Json:
    return {"lan": {"networks": [{"name": "north", "vlanId": 41}]}}


def test_a_composed_check_sees_the_profiles_inherited_rows() -> None:
    found = plan_configuration(
        "edge", EDGE, _units({}), {}, Facts(), Context(), profile={DS: _lan()}
    )
    assert [(f.rule, f.severity) for f in found.findings] == [
        ("composed_sample", "warning")
    ]


def test_a_profile_save_breaking_a_composed_rule_is_refused_naming_the_edge() -> None:
    profile = ConfigurationPart(
        "profile",
        PROFILE,
        _units({}),
        {DS: {"lan": {"networks": {"41": {"name": "north"}}}}},
    )
    edge = ConfigurationPart(
        "edge", EDGE, _units({}), {}, profile={DS: {}}, name="branch-west"
    )
    facts = Facts(edge_profiles={EDGE: PROFILE})
    result = plan_save([profile, edge], ObjectPlan({}, ()), facts, Context())
    (found,) = refusals(result.findings)
    assert found.rule == "composed_sample"
    assert found.data["edge"] == "branch-west"
    assert result.rounds == ()


def test_a_stored_composed_break_the_document_leaves_alone_is_a_warning() -> None:
    found = plan_configuration(
        "edge", EDGE, _units(_lan()), {DS: {}}, Facts(), Context()
    )
    assert [(f.rule, f.severity) for f in found.findings] == [
        ("composed_sample", "warning")
    ]
