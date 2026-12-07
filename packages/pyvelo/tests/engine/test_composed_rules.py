from collections.abc import Callable, Mapping
from typing import Final

import pytest
from pyvelo.engine import checks, schema
from pyvelo.engine.checks import Broken
from pyvelo.engine.configuration import (
    Prepared,
    Unit,
    plan_configuration,
    prepare_configuration,
)
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json, is_dict
from pyvelo.engine.objects import ObjectPlan
from pyvelo.engine.records import Context
from pyvelo.engine.save import ConfigurationPart, plan_save
from pyvelo.engine.schedule import Plan

DS: Final = "deviceSettings"
PROFILE: Final = 10
EDGE: Final = 20


def composed_sample(value: Json) -> Broken:
    lan = value.get("lan") if is_dict(value) else None
    if is_dict(lan) and lan.get("networks"):
        return (("composed_sample", {"why": "Remove the inherited network."}),)
    return ()


@pytest.fixture
def sample_check(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(schema, "COMPOSED_EDGE_CHECKS", (composed_sample,))


def _units(raw: Json) -> dict[str, Unit]:
    return {DS: Unit(DS, 1, 1, raw, {})}


def _lan() -> Json:
    return {"lan": {"networks": [{"name": "north", "vlanId": 41}]}}


@pytest.mark.usefixtures("sample_check")
def test_a_composed_check_sees_the_profiles_inherited_rows() -> None:
    found = plan_configuration(
        "edge", EDGE, _units({}), {}, Facts(), Context(), profile={DS: _lan()}
    )
    assert [(f.rule, f.severity) for f in found.findings] == [
        ("composed_sample", "warning")
    ]


@pytest.mark.usefixtures("sample_check")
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


@pytest.mark.usefixtures("sample_check")
def test_a_stored_composed_break_the_document_leaves_alone_is_a_warning() -> None:
    found = plan_configuration(
        "edge", EDGE, _units(_lan()), {DS: {}}, Facts(), Context()
    )
    assert [(f.rule, f.severity) for f in found.findings] == [
        ("composed_sample", "warning")
    ]


def _routed(*, overlay: str = "DISABLED", **extra: Json) -> Json:
    return {"name": "GE1", "wanOverlay": overlay, "disabled": False, **extra}


def _segment() -> Json:
    return {"segment": {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}}


@pytest.mark.parametrize("planner", [plan_configuration, prepare_configuration])
def test_ha_on_a_routed_port_is_refused_naming_the_port(
    planner: Callable[..., Plan | Prepared],
) -> None:
    plan = planner(
        "edge",
        EDGE,
        _units({"routedInterfaces": [_routed()]}),
        {DS: {"ha": {"enabled": True, "interface": "GE1"}}},
        Facts(),
        Context(),
    )
    (found,) = refusals(plan.findings)
    assert found.rule == "ha_on_switched_access_port"
    assert found.data["interface"] == "GE1"


@pytest.mark.parametrize(
    ("port", "broken"),
    [
        ({"name": "GE1", "type": "wired", "portMode": "access"}, False),
        (
            {"name": "GE1", "type": "wired", "portMode": "access", "disabled": True},
            True,
        ),
        ({"name": "GE1", "type": "wired", "portMode": "access", "slave": True}, True),
        ({"name": "GE1", "type": "wired", "portMode": "trunk"}, True),
    ],
)
def test_ha_on_an_effective_switched_port(port: Json, *, broken: bool) -> None:
    settings: Json = {
        "lan": {"interfaces": [port]},
        "ha": {"enabled": True, "interface": "GE1"},
    }
    plan = plan_configuration("edge", EDGE, _units(settings), {}, Facts(), Context())
    assert any(f.rule == "ha_on_switched_access_port" for f in plan.findings) is broken


def test_disabling_the_last_wan_overlay_on_a_segment_based_edge_is_refused() -> None:
    settings: Json = {
        "segments": [_segment()],
        "routedInterfaces": [_routed(overlay="AUTO_DISCOVERED")],
    }
    plan = plan_configuration(
        "edge",
        EDGE,
        _units(settings),
        {DS: {"routed_interfaces": {"GE1": {"wan_overlay": "DISABLED"}}}},
        Facts(),
        Context(),
    )
    assert "segment_edge_needs_wan_overlay" in {f.rule for f in refusals(plan.findings)}


def test_an_inherited_wan_overlay_counts() -> None:
    settings: Json = {"segments": [_segment()], "routedInterfaces": [_routed()]}
    profile: Json = {
        "segments": [_segment()],
        "routedInterfaces": [_routed(overlay="AUTO_DISCOVERED")],
    }
    plan = plan_configuration(
        "edge", EDGE, _units(settings), {}, Facts(), Context(), profile={DS: profile}
    )
    assert "segment_edge_needs_wan_overlay" not in {f.rule for f in plan.findings}


@pytest.mark.parametrize("overlay", ["AUTO_DISCOVERED", "DISABLED"])
def test_one_to_one_nat_is_judged_against_the_wan_overlay(overlay: str) -> None:
    firewall: Json = {
        "inbound": [
            {
                "name": "publish",
                "action": {
                    "type": "one_to_one_nat",
                    "interface": "GE1",
                },
            }
        ]
    }
    units = {
        **_units({"routedInterfaces": [_routed(overlay=overlay)]}),
        "firewall": Unit("firewall", 2, 1, firewall, {}),
    }
    plan = plan_configuration("edge", EDGE, units, {}, Facts(), Context())
    assert ("one_to_one_nat_needs_wan_overlay" in {f.rule for f in plan.findings}) is (
        overlay == "DISABLED"
    )


def _composed_findings(settings: Json) -> set[str]:
    plan = plan_configuration("edge", EDGE, _units(settings), {}, Facts(), Context())
    return {found.rule for found in plan.findings}


@pytest.mark.parametrize(
    ("local", "multihop", "broken"),
    [
        ("192.0.2.6", False, False),
        ("192.0.2.7", False, True),
        ("192.0.2.7", True, False),
    ],
)
def test_bfd_single_hop_requires_a_local_address(
    local: str, *, multihop: bool, broken: bool
) -> None:
    settings: Json = {
        "routedInterfaces": [
            _routed(segmentId=0, addressing={"cidrIp": "192.0.2.6", "cidrPrefix": 24}),
            {"name": "GE2", "segmentId": 1, "addressing": {"cidrIp": "192.0.2.7"}},
        ],
        "segments": [
            {
                "segment": {"segmentId": 0},
                "bfd": {
                    "enabled": True,
                    "rules": [
                        {
                            "localAddress": local,
                            "peerAddress": "192.0.2.8",
                            "multiHop": multihop,
                        }
                    ],
                },
            }
        ],
    }
    assert ("bfd_local_address_owned" in _composed_findings(settings)) is broken


@pytest.mark.parametrize(
    ("gateway", "broken"), [("192.0.2.7", False), ("198.51.100.1", True)]
)
def test_a_static_route_can_omit_its_interface_for_a_gateway_on_the_segment(
    gateway: str, *, broken: bool
) -> None:
    settings: Json = {
        "lan": {
            "networks": [
                {
                    "name": "north",
                    "vlanId": 41,
                    "segmentId": 0,
                    "cidrIp": "192.0.2.6",
                    "cidrPrefix": 24,
                    "interfaces": ["GE2"],
                },
                {
                    "name": "south",
                    "vlanId": 42,
                    "segmentId": 1,
                    "cidrIp": "198.51.100.6",
                    "cidrPrefix": 24,
                    "interfaces": ["GE3"],
                },
            ]
        },
        "segments": [
            {
                "segment": {"segmentId": 0},
                "routes": {
                    "static": [{"destination": "203.0.113.0", "gateway": gateway}]
                },
            }
        ],
    }
    assert ("static_route_interface_needed" in _composed_findings(settings)) is broken


@pytest.mark.parametrize(("area", "broken"), [(1, False), (2, True)])
def test_an_interface_ospf_area_must_be_in_its_segment(
    area: int, *, broken: bool
) -> None:
    settings: Json = {
        "routedInterfaces": [
            _routed(segmentId=0, ospf={"enabled": True, "area": [area]})
        ],
        "segments": [{"segment": {"segmentId": 0}, "ospf": {"areas": [{"id": 1}]}}],
    }
    assert ("ospf_area_known" in _composed_findings(settings)) is broken


@pytest.mark.parametrize(("area", "broken"), [(1, False), (2, True)])
def test_an_ipv6_ospf_area_is_read_from_the_profiles_v6_detail(
    area: int, *, broken: bool
) -> None:
    metadata: Json = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}
    profile: Json = {
        "segments": [
            {
                "segment": metadata,
                "ospf": {"enabled": True, "v6Detail": {"areas": [{"id": 1}]}},
            }
        ]
    }
    settings: Json = {
        "segments": [{"segment": metadata, "ospf": {"enabled": True}}],
        "routedInterfaces": [
            _routed(
                override=True,
                segmentId=0,
                disableV6=False,
                v6Detail={"ospf": {"enabled": True, "area": [area]}},
            )
        ],
    }
    plan = plan_configuration(
        "edge", EDGE, _units(settings), {}, Facts(), Context(), profile={DS: profile}
    )
    assert ("ospf_area_known" in {f.rule for f in plan.findings}) is broken


def _global_ospf_plan(
    ospf: Json, edits: Mapping[str, Json], segment: int | None = None
) -> Plan:
    metadata: Json = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}
    profile: Json = {
        "segments": [
            {"segment": metadata, "ospf": {"enabled": True, "areas": [{"id": 1}]}}
        ]
    }
    settings: Json = {
        "segments": [{"segment": metadata, "ospf": {"enabled": True}}],
        "routedInterfaces": [
            _routed(override=True, ospf=ospf)
            if segment is None
            else _routed(override=True, ospf=ospf, segmentId=segment)
        ],
    }
    return plan_configuration(
        "edge", EDGE, _units(settings), edits, Facts(), Context(), profile={DS: profile}
    )


@pytest.mark.parametrize(("area", "broken"), [(1, False), (2, True)])
def test_an_unbound_parent_uses_the_global_segments_ospf_areas(
    area: int, *, broken: bool
) -> None:
    plan = _global_ospf_plan({"enabled": True, "area": [area]}, {}, -1)
    found = [f for f in plan.findings if f.rule == "ospf_area_known"]
    assert bool(found) is broken
    if broken:
        (finding,) = found
        assert finding.data["segment"] == 0
        assert "segmentId -1" in str(finding.data["why"])


@pytest.mark.parametrize(("area", "broken"), [(1, False), (2, True)])
def test_an_unbound_parent_may_enable_ospf_with_a_global_area(
    area: int, *, broken: bool
) -> None:
    edits: Mapping[str, Json] = {
        DS: {"routed_interfaces": {"GE1": {"ospf": {"enabled": True, "area": [area]}}}}
    }
    plan = _global_ospf_plan({"enabled": False, "area": [1]}, edits, -1)
    refused = refusals(plan.findings)
    assert "ospf_area_known" not in {f.rule for f in plan.findings}
    if broken:
        (found,) = refused
        assert found.rule == "reference_unknown"
        assert "segmentId -1" in str(found.data["why"])
    else:
        assert not refused


def test_a_missing_routed_segment_id_reads_as_the_global_segment() -> None:
    edits: Mapping[str, Json] = {
        DS: {"routed_interfaces": {"GE1": {"ospf": {"enabled": True, "area": [1]}}}}
    }
    plan = _global_ospf_plan({"enabled": False, "area": [1]}, edits)
    assert "ospf_area_known" not in {f.rule for f in plan.findings}


def test_single_hop_bfd_on_an_unbound_parents_address_is_global() -> None:
    settings: Json = {
        "routedInterfaces": [
            _routed(segmentId=-1, addressing={"cidrIp": "192.0.2.1", "cidrPrefix": 24})
        ],
        "segments": [
            {
                "segment": {"segmentId": 0},
                "bfd": {
                    "enabled": True,
                    "rules": [
                        {
                            "localAddress": "192.0.2.1",
                            "peerAddress": "192.0.2.8",
                            "multiHop": False,
                        }
                    ],
                },
            }
        ],
    }
    assert "bfd_local_address_owned" not in _composed_findings(settings)


def test_an_unknown_area_on_an_unbound_parent_names_the_global_segment() -> None:
    def segment(number: int, name: str, area: int) -> Json:
        return {
            "segment": {"segmentId": number, "name": name, "type": "REGULAR"},
            "ospf": {"enabled": True, "areas": [{"id": area, "name": f"a{area}"}]},
        }

    row: Json = {
        "name": "GE1",
        "wanOverlay": "AUTO_DISCOVERED",
        "segmentId": -1,
        "ospf": {"enabled": True, "area": [1]},
    }
    settings: Json = {
        "segments": [segment(0, "Global Segment", 1), segment(2, "Guest", 2)],
        "models": {"edge6X0": {"routedInterfaces": [row]}},
    }
    edits: Json = {
        DS: {
            "models": {
                "edge6X0": {"routed_interfaces": {"GE1": {"ospf": {"area": [2]}}}}
            }
        }
    }
    plan = plan_configuration(
        "profile", PROFILE, _units(settings), edits, Facts(), Context()
    )
    (found,) = (f for f in plan.findings if f.rule == "reference_unknown")
    assert "global segment" in str(found.data["why"])
    assert "segmentId -1" in str(found.data["why"])


NAT_RULE: Final[Json] = {
    "type": "source",
    "insideCidrIp": "10.0.0.1",
    "insideCidrPrefix": 32,
    "insideNetmask": "255.255.255.255",
    "outsideCidrIp": "192.0.2.1",
    "outsideCidrPrefix": 32,
    "outsideNetmask": "255.255.255.255",
}


def _nat_segment(**held: Json) -> Json:
    return {"segment": {"segmentId": 0, "name": "S0", "type": "REGULAR"}, **held}


def _edge_nat_findings(
    stored: Json, document: Json, profile_nat: Json | None
) -> list[tuple[str, str, Json]]:
    held: dict[str, Json] = {} if profile_nat is None else {"nat": profile_nat}
    profile: Json = {"segments": [_nat_segment(**held)]}
    plan = plan_configuration(
        "edge",
        EDGE,
        _units(stored),
        {DS: document},
        Facts(),
        Context(),
        profile={DS: profile},
    )
    return [
        (f.rule, f.severity, f.data["segment"])
        for f in plan.findings
        if f.rule == "edge_nat_needs_profile_nat"
    ]


def test_new_edge_nat_under_a_profile_segment_without_nat_is_refused() -> None:
    document: Json = {"segments": {"S0": {"nat": {"rules": [NAT_RULE]}}}}
    found = _edge_nat_findings({"segments": [_nat_segment()]}, document, None)
    assert found == [("edge_nat_needs_profile_nat", "refusal", 0)]


def test_stored_edge_nat_under_a_profile_segment_without_nat_warns() -> None:
    stored: Json = {
        "segments": [_nat_segment(nat={"override": True, "rules": [NAT_RULE]})]
    }
    found = _edge_nat_findings(stored, {}, None)
    assert found == [("edge_nat_needs_profile_nat", "warning", 0)]


def test_edge_nat_under_an_empty_profile_nat_is_not_judged() -> None:
    document: Json = {"segments": {"S0": {"nat": {"rules": [NAT_RULE]}}}}
    empty: Json = {"rules": [], "dualRules": []}
    found = _edge_nat_findings({"segments": [_nat_segment()]}, document, empty)
    assert found == []


def test_edge_nat_is_not_judged_without_the_profile() -> None:
    settings: Json = {"segments": [_nat_segment(nat={"rules": [NAT_RULE]})]}
    assert checks.edge_nat_needs_profile_nat(settings, None) == ()
