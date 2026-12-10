import copy
from collections.abc import Callable, Mapping
from typing import Any, Final, cast

import pytest
import ui_bases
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
from pyvelo.engine.places import Layer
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


PORT: Final = "GE3"
MODEL: Final = "edge6X0"
GLOBAL_SEGMENT: Final[dict[str, Any]] = {
    "segmentId": 0,
    "name": "Global Segment",
    "type": "REGULAR",
}


def _merged(base: dict[str, Any], extra: Mapping[str, Json]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in extra.items():
        held = result.get(key) if is_dict(result) else None
        if is_dict(held) and is_dict(value):
            result[key] = _merged(held, value)
        else:
            result[key] = value
    return result


def _routed(
    name: str = PORT, *, overlay: str = "DISABLED", **extra: Json
) -> dict[str, Any]:
    return _merged(ui_bases.ui_routed(name), {"wanOverlay": overlay, **extra})


def _model_routed(*, overlay: str = "DISABLED", **extra: Json) -> dict[str, Any]:
    block = ui_bases.ui_module("deviceSettings")["models"][MODEL]
    (row,) = (r for r in block["routedInterfaces"] if r["name"] == PORT)
    return _merged(row, {"wanOverlay": overlay, **extra})


def _segment(number: int = 0, **sections: Json) -> dict[str, Any]:
    descriptor = {**GLOBAL_SEGMENT, "segmentId": number}
    entry = ui_bases.ui_segment_entry(DS, descriptor, layer="edge")
    return _merged(entry, sections)


def _profile_segment(number: int = 0, **sections: Json) -> dict[str, Any]:
    descriptor = {**GLOBAL_SEGMENT, "segmentId": number}
    return _merged(ui_bases.ui_segment_entry(DS, descriptor), sections)


def _settings(**root: Json) -> dict[str, Any]:
    return _merged(ui_bases.ui_module(DS, layer="edge"), root)


def _profile(rows: list[dict[str, Any]] | None = None, **root: Json) -> dict[str, Any]:
    data = ui_bases.ui_module(DS)
    if rows is not None:
        data["models"][MODEL]["routedInterfaces"] = rows
    return _merged(data, root)


def _lan_port(**held: Json) -> dict[str, Any]:
    block = ui_bases.ui_module(DS)["models"][MODEL]
    return {**copy.deepcopy(block["lan"]["interfaces"][0]), "name": "GE1", **held}


@pytest.mark.parametrize("planner", [plan_configuration, prepare_configuration])
def test_ha_on_a_routed_port_is_refused_naming_the_port(
    planner: Callable[..., Plan | Prepared],
) -> None:
    plan = planner(
        "edge",
        EDGE,
        _units(_settings(routedInterfaces=[_routed()])),
        {DS: {"ha": {"enabled": True, "interface": PORT}}},
        Facts(),
        Context(),
    )
    (found,) = refusals(plan.findings)
    assert found.rule == "ha_on_switched_access_port"
    assert found.data["interface"] == PORT


@pytest.mark.parametrize(
    ("port", "broken"),
    [
        (_lan_port(), False),
        (_lan_port(disabled=True), True),
        (_lan_port(slave=True), True),
        (_lan_port(portMode="trunk"), True),
    ],
)
def test_ha_on_an_effective_switched_port(port: Json, *, broken: bool) -> None:
    settings = _settings(
        lan={"interfaces": [port]}, ha={"enabled": True, "interface": "GE1"}
    )
    plan = plan_configuration("edge", EDGE, _units(settings), {}, Facts(), Context())
    assert any(f.rule == "ha_on_switched_access_port" for f in plan.findings) is broken


def test_disabling_the_last_wan_overlay_on_a_segment_based_edge_is_refused() -> None:
    settings = _settings(
        segments=[_segment()],
        routedInterfaces=[_routed(overlay="AUTO_DISCOVERED")],
    )
    plan = plan_configuration(
        "edge",
        EDGE,
        _units(settings),
        {DS: {"routed_interfaces": {PORT: {"wan_overlay": "DISABLED"}}}},
        Facts(),
        Context(),
    )
    assert "segment_edge_needs_wan_overlay" in {f.rule for f in refusals(plan.findings)}


def test_an_inherited_wan_overlay_counts() -> None:
    settings = _settings(segments=[_segment()], routedInterfaces=[_routed()])
    profile = _profile([_model_routed(overlay="AUTO_DISCOVERED")])
    plan = plan_configuration(
        "edge",
        EDGE,
        _units(settings),
        {},
        Facts(models={EDGE: MODEL}),
        Context(),
        profile={DS: profile},
    )
    assert "segment_edge_needs_wan_overlay" not in {f.rule for f in plan.findings}


def _partial_override(stored: Json, rows: list[dict[str, Any]]) -> Prepared | Plan:
    kept = [{"name": row["name"]} for row in rows if row["name"] != PORT]
    doc: Json = {
        "routedInterfaces": [
            {"name": PORT, "segmentId": -1, "natDirect": False},
            *kept,
        ]
    }
    return prepare_configuration(
        "edge",
        EDGE,
        _units(_settings(segments=[_segment()], routedInterfaces=stored)),
        {DS: doc},
        Facts(models={EDGE: MODEL}),
        Context(),
        profile={DS: _profile(rows)},
    )


def test_a_partial_edge_override_row_starts_from_the_default() -> None:
    inherited = _model_routed(overlay="DISABLED", pingResponse=False)
    other = {**_model_routed(overlay="AUTO_DISCOVERED"), "name": "GE4"}
    prepared = _partial_override([_routed("GE4")], [inherited, other])
    settings = prepared.ends[DS]
    assert is_dict(settings)
    rows = cast("list[dict[str, Json]]", settings["routedInterfaces"])
    held = (rows[0]["name"], rows[0]["segmentId"], rows[0]["natDirect"])
    assert held == (PORT, -1, False)
    assert (rows[0]["wanOverlay"], rows[0]["pingResponse"]) == ("AUTO_DISCOVERED", True)
    (warned,) = [f for f in prepared.findings if f.rule == "default_replaces_profile"]
    assert "wanOverlay" in warned.names


def test_a_partial_row_with_no_inherited_row_is_refused() -> None:
    other = _routed("GE4", overlay="AUTO_DISCOVERED", override=True)
    prepared = _partial_override([other], [])
    assert "segment_edge_needs_wan_overlay" in {
        f.rule for f in refusals(prepared.findings)
    }


@pytest.mark.parametrize("overlay", ["AUTO_DISCOVERED", "DISABLED"])
def test_one_to_one_nat_is_judged_against_the_wan_overlay(overlay: str) -> None:
    firewall: Json = {
        "inbound": [
            {
                "name": "publish",
                "action": {
                    "type": "one_to_one_nat",
                    "interface": PORT,
                },
            }
        ]
    }
    units = {
        **_units(_settings(routedInterfaces=[_routed(overlay=overlay)])),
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
    settings = _settings(
        routedInterfaces=[
            _routed(segmentId=0, addressing={"cidrIp": "192.0.2.6", "cidrPrefix": 24}),
            _routed("GE4", segmentId=1, addressing={"cidrIp": "192.0.2.7"}),
        ],
        segments=[
            _segment(
                bfd={
                    "enabled": True,
                    "rules": [
                        {
                            "localAddress": local,
                            "peerAddress": "192.0.2.8",
                            "multiHop": multihop,
                        }
                    ],
                }
            )
        ],
    )
    assert ("bfd_local_address_owned" in _composed_findings(settings)) is broken


@pytest.mark.parametrize(
    ("gateway", "broken"), [("192.0.2.7", False), ("198.51.100.1", True)]
)
def test_a_static_route_can_omit_its_interface_for_a_gateway_on_the_segment(
    gateway: str, *, broken: bool
) -> None:
    settings = _settings(
        lan={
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
        segments=[
            _segment(
                routes={"static": [{"destination": "203.0.113.0", "gateway": gateway}]}
            )
        ],
    )
    assert ("static_route_interface_needed" in _composed_findings(settings)) is broken


@pytest.mark.parametrize(
    ("defined", "area", "broken"),
    [
        (1, 1, False),
        (1, 2, True),
        ("0.0.0.1", "0.0.0.1", False),
        ("0.0.0.1", 1, True),
        (1, "0.0.0.1", True),
    ],
)
def test_an_interface_ospf_area_must_be_in_its_segment(
    defined: Json, area: Json, *, broken: bool
) -> None:
    settings = _settings(
        routedInterfaces=[_routed(segmentId=0, ospf={"enabled": True, "area": [area]})],
        segments=[_segment(ospf={"areas": [{"id": defined}]})],
    )
    assert ("ospf_area_known" in _composed_findings(settings)) is broken


@pytest.mark.parametrize(("area", "broken"), [(1, False), (2, True)])
def test_an_ipv6_ospf_area_is_read_from_the_profiles_v6_detail(
    area: int, *, broken: bool
) -> None:
    profile = _profile(
        segments=[
            _profile_segment(ospf={"enabled": True, "v6Detail": {"areas": [{"id": 1}]}})
        ]
    )
    settings = _settings(
        segments=[_segment(ospf={"enabled": True})],
        routedInterfaces=[
            _routed(
                override=True,
                segmentId=0,
                disableV6=False,
                v6Detail={"ospf": {"enabled": True, "area": [area]}},
            )
        ],
    )
    plan = plan_configuration(
        "edge", EDGE, _units(settings), {}, Facts(), Context(), profile={DS: profile}
    )
    assert ("ospf_area_known" in {f.rule for f in plan.findings}) is broken


def _global_ospf_plan(
    ospf: Json, edits: Mapping[str, Json], segment: int | None = None
) -> Plan:
    profile = _profile(
        segments=[_profile_segment(ospf={"enabled": True, "areas": [{"id": 1}]})]
    )
    settings = _settings(
        segments=[_segment(ospf={"enabled": True})],
        routedInterfaces=[
            _routed(override=True, ospf=ospf)
            if segment is None
            else _routed(override=True, ospf=ospf, segmentId=segment)
        ],
    )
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
        DS: {"routed_interfaces": {PORT: {"ospf": {"enabled": True, "area": [area]}}}}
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
        DS: {"routed_interfaces": {PORT: {"ospf": {"enabled": True, "area": [1]}}}}
    }
    plan = _global_ospf_plan({"enabled": False, "area": [1]}, edits)
    assert "ospf_area_known" not in {f.rule for f in plan.findings}


def test_single_hop_bfd_on_an_unbound_parents_address_is_global() -> None:
    settings = _settings(
        routedInterfaces=[
            _routed(segmentId=-1, addressing={"cidrIp": "192.0.2.1", "cidrPrefix": 24})
        ],
        segments=[
            _segment(
                bfd={
                    "enabled": True,
                    "rules": [
                        {
                            "localAddress": "192.0.2.1",
                            "peerAddress": "192.0.2.8",
                            "multiHop": False,
                        }
                    ],
                }
            )
        ],
    )
    assert "bfd_local_address_owned" not in _composed_findings(settings)


def test_an_unknown_area_on_an_unbound_parent_names_the_global_segment() -> None:
    def segment(number: int, name: str, area: int) -> Json:
        entry = _profile_segment(
            number,
            ospf={"enabled": True, "areas": [{"id": area, "name": f"a{area}"}]},
        )
        entry["segment"]["name"] = name
        return entry

    row = _model_routed(
        overlay="AUTO_DISCOVERED", segmentId=-1, ospf={"enabled": True, "area": [1]}
    )
    settings = _profile(
        [row], segments=[segment(0, "Global Segment", 1), segment(2, "Guest", 2)]
    )
    edits: Json = {
        DS: {"models": {MODEL: {"routed_interfaces": {PORT: {"ospf": {"area": [2]}}}}}}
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


def _nat_segment(layer: Layer = "edge", **held: Json) -> dict[str, Any]:
    descriptor = {"segmentId": 0, "name": "S0", "type": "REGULAR"}
    entry = ui_bases.ui_segment_entry(DS, descriptor, layer=layer)
    return _merged(entry, held)


def _edge_nat_findings(
    stored: Json, document: Json, profile_nat: Json | None
) -> list[tuple[str, str, Json]]:
    held: dict[str, Json] = {} if profile_nat is None else {"nat": profile_nat}
    entry = _nat_segment("profile", **held)
    if profile_nat is None:
        del entry["nat"]
    profile = _profile(segments=[entry])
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
    found = _edge_nat_findings(_settings(segments=[_nat_segment()]), document, None)
    assert found == [("edge_nat_needs_profile_nat", "refusal", 0)]


def test_stored_edge_nat_under_a_profile_segment_without_nat_warns() -> None:
    stored = _settings(
        segments=[_nat_segment(nat={"override": True, "rules": [NAT_RULE]})]
    )
    found = _edge_nat_findings(stored, {}, None)
    assert found == [("edge_nat_needs_profile_nat", "warning", 0)]


def test_edge_nat_under_an_empty_profile_nat_is_not_judged() -> None:
    document: Json = {"segments": {"S0": {"nat": {"rules": [NAT_RULE]}}}}
    empty: Json = {"rules": [], "dualRules": []}
    found = _edge_nat_findings(_settings(segments=[_nat_segment()]), document, empty)
    assert found == []


def test_edge_nat_is_not_judged_without_the_profile() -> None:
    settings = _settings(segments=[_nat_segment(nat={"rules": [NAT_RULE]})])
    assert checks.edge_nat_needs_profile_nat(settings, None) == ()
