from typing import Final

import pytest
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.contracts import ModuleStep, placeholder
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.records import Context
from pyvelo.engine.schedule import Plan

DS: Final = "deviceSettings"
COLLECTOR: Final = "00000000-0000-0000-0000-000000000001"


def _settings() -> Json:
    return {
        "segments": [
            {
                "segment": {"segmentId": 0, "name": "Global", "type": "REGULAR"},
                "netflow": {
                    "enabled": True,
                    "collectors": [
                        {
                            "logicalId": COLLECTOR,
                            "name": "Flows",
                            "type": "NETFLOW_COLLECTOR",
                        }
                    ],
                },
            }
        ]
    }


def _remove_collectors() -> Json:
    return {"segments": {"Global": {"netflow": {"collectors": []}}}}


def _plan(settings: Json, document: Json) -> Plan:
    return plan_configuration(
        "profile",
        1,
        {DS: Unit(DS, 10, 1, settings, {})},
        {DS: document},
        Facts(),
        Context(),
    )


def test_removing_every_netflow_collector_writes_netflow_disabled() -> None:
    plan = _plan(_settings(), _remove_collectors())
    assert refusals(plan.findings) == ()
    saved = plan.ends[DS]
    assert is_dict(saved)
    segments = saved["segments"]
    assert is_list(segments)
    assert is_dict(segments[0])
    assert segments[0]["netflow"] == {"enabled": False, "collectors": []}


def test_netflow_read_back_plans_nothing() -> None:
    first = _plan(_settings(), _remove_collectors())
    assert first.rounds
    assert _plan(first.ends[DS], _remove_collectors()).rounds == ()


@pytest.mark.parametrize(
    ("enabled", "turn_on", "expected"),
    [
        (True, True, [False, True]),
        (True, False, [False, False]),
        (False, False, [False]),
        (False, True, [True]),
    ],
)
def test_an_ha_interface_change_uses_a_separate_write_to_turn_off_active_ha(
    *, enabled: bool, turn_on: bool, expected: list[bool]
) -> None:
    settings: Json = {
        "ha": {"enabled": enabled, "interface": "GE1"},
        "lan": {
            "interfaces": [
                {"name": "GE1", "type": "wired", "portMode": "access"},
                {"name": "GE2", "type": "wired", "portMode": "access"},
            ]
        },
    }
    plan = plan_configuration(
        "edge",
        1,
        {DS: Unit(DS, 10, 1, settings, {})},
        {DS: {"ha": {"enabled": turn_on, "interface": "GE2"}}},
        Facts(),
        Context(),
    )
    assert refusals(plan.findings) == ()
    assert [len(r) for r in plan.rounds] == [1] * len(expected)
    actual: list[Json] = []
    interfaces: list[Json] = []
    for index, (step,) in enumerate(plan.rounds):
        assert isinstance(step, ModuleStep)
        assert step.version == (1 if index == 0 else placeholder("version", index - 1))
        assert is_dict(step.data)
        ha = step.data["ha"]
        assert is_dict(ha)
        actual.append(ha["enabled"])
        interfaces.append(ha["interface"])
    assert actual == expected
    assert interfaces == (["GE1", "GE2"] if enabled else ["GE2"])
