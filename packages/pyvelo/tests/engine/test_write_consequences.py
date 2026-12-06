from typing import Final

import pytest
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.contracts import ModuleStep, placeholder
from pyvelo.engine.facts import Facts, SegmentFact, ServiceFact
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.objects import ObjectPlan
from pyvelo.engine.records import Context
from pyvelo.engine.save import ConfigurationPart, plan_save
from pyvelo.engine.schedule import Plan
from refs_helpers import (
    CONFIG,
    DNS_A,
    DS_ID,
    PRIMARY,
    SEG0,
    SEG0_OBJECT,
    SEGMENT,
    dns,
    segment_entry,
    segment_row,
    service_row,
)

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
        assert step.refs is None
        assert step.version == (1 if index == 0 else placeholder("version", index - 1))
        assert is_dict(step.data)
        ha = step.data["ha"]
        assert is_dict(ha)
        actual.append(ha["enabled"])
        interfaces.append(ha["interface"])
    assert actual == expected
    assert interfaces == (["GE1", "GE2"] if enabled else ["GE2"])


@pytest.mark.parametrize("combined", [False, True])
def test_ha_disable_keeps_current_rows_until_the_interface_and_dns_change(
    *, combined: bool
) -> None:
    settings: Json = {
        "ha": {"enabled": True, "interface": "GE1"},
        "lan": {
            "interfaces": [
                {"name": port, "type": "wired", "portMode": "access"}
                for port in ("GE1", "GE2")
            ]
        },
        "segments": [segment_entry(0, "Global", SEG0, dns=dns(primary=True))],
    }
    refs: dict[str, Json] = {
        SEGMENT: segment_row(0, SEG0_OBJECT, SEG0),
        PRIMARY: [service_row(PRIMARY, DNS_A, 701, SEG0_OBJECT, SEG0)],
    }
    vnf = "deviceSettings:vnfs:edge"
    stored_refs = {**refs, vnf: service_row(vnf, COLLECTOR, 702, SEG0_OBJECT, SEG0)}
    unit = Unit(DS, DS_ID, "v1", settings, stored_refs)
    document: dict[str, Json] = {
        DS: {"ha": {"interface": "GE2"}, "segments": {"Global": {"dns": None}}}
    }
    facts = Facts(
        segments={0: SegmentFact(SEG0_OBJECT, "Global", SEG0)},
        services={DNS_A: ServiceFact(701, "dns")},
    )
    if combined:
        parts = [
            ConfigurationPart("edge", CONFIG, {DS: unit}, document),
            ConfigurationPart("profile", CONFIG + 1, {}, {}),
        ]
        plan = plan_save(parts, ObjectPlan({}, ()), facts, Context())
    else:
        plan = plan_configuration(
            "edge", CONFIG, {DS: unit}, document, facts, Context()
        )

    assert refusals(plan.findings) == ()
    ((disable,), (move,)) = plan.rounds
    assert isinstance(disable, ModuleStep)
    assert isinstance(move, ModuleStep)
    assert disable.refs == refs
    assert move.refs == {SEGMENT: refs[SEGMENT]}
    assert move.version == placeholder("version", 0)
