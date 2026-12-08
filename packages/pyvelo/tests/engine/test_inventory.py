from dataclasses import replace
from typing import Any, Final

import pytest
import ui_bases
from pyvelo.engine.configuration import Unit, plan_configuration, profile_sets
from pyvelo.engine.contracts import ModuleStep
from pyvelo.engine.effective import edge_sets
from pyvelo.engine.facts import Facts, SegmentFact
from pyvelo.engine.findings import refusals
from pyvelo.engine.inventory import (
    block_view,
    interface_segments,
    overlay_interfaces,
    port_members,
)
from pyvelo.engine.json import ABSENT, Json
from pyvelo.engine.paths import FieldStep, Path, render
from pyvelo.engine.places import Scope
from pyvelo.engine.records import Context
from pyvelo.engine.schedule import Plan
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.validate import (
    OVERLAY_SET,
    Violation,
    edge_held_sets,
    judged,
    located,
    provided,
    violations,
)
from segment_helpers import GLOBAL, descriptor, ds_entry, firewall_entry
from ui_shape import Layer

DS: Final = schema_of(MODULE_ROOTS["deviceSettings"])
FW: Final = schema_of(MODULE_ROOTS["firewall"])
QOS: Final = schema_of(MODULE_ROOTS["QOS"])
EDGE: Final = Scope(layer="edge", module="deviceSettings")
PROFILE: Final = Scope(layer="profile", module="deviceSettings")
EDGE_QOS: Final = Scope(layer="edge", module="QOS")


def _segment(number: int, layer: Layer = "profile", **sections: Any) -> dict[str, Json]:
    descriptor: Json = {"segmentId": number, "name": f"S{number}", "type": "REGULAR"}
    entry = ui_bases.ui_segment_entry("deviceSettings", descriptor, layer=layer)
    entry.update(sections)
    return entry


def _ge(name: str, subinterfaces: list[int] | None = None) -> dict[str, Json]:
    row: dict[str, Json] = {"name": name}
    if subinterfaces is not None:
        row["subinterfaces"] = [
            {"subinterfaceId": i, "segmentId": 0} for i in subinterfaces
        ]
    return row


def _ds(
    loopbacks: dict[str, Json] | None = None,
    routed: list[dict[str, Any]] | None = None,
    lan_interfaces: list[str] | None = None,
    layer: Layer = "profile",
) -> dict[str, Json]:
    raw: dict[str, Any] = ui_bases.ui_module(
        "deviceSettings", [_segment(0, layer)], layer=layer
    )
    if loopbacks is not None:
        raw["loopbackInterfaces"] = loopbacks
    if routed is not None:
        raw["routedInterfaces"] = routed
        names = {row["name"] for row in routed}
        for entry in raw["segments"]:
            routes = entry.get("routes")
            if isinstance(routes, dict):
                routes["static"] = [
                    r for r in routes["static"] if r["wanInterface"] in names
                ]
    if lan_interfaces is not None:
        raw["lan"]["interfaces"] = [{"name": n} for n in lan_interfaces]
    return raw


def _ds_segment(
    number: int,
    bgp_neighbor_source: str | None = None,
    syslog_source: str | None = None,
    layer: Layer = "profile",
) -> dict[str, Json]:
    sections: dict[str, Json] = {}
    if bgp_neighbor_source is not None:
        neighbor: Json = {
            "neighborIp": "10.0.0.2",
            "neighborAS": "65000",
            "sourceInterface": bgp_neighbor_source,
        }
        sections["bgp"] = {"enabled": True, "neighbors": [neighbor]}
    if syslog_source is not None:
        collector: Json = {"host": "10.0.0.9", "sourceInterface": syslog_source}
        sections["syslog"] = {"collectors": [collector]}
    data = ui_bases.ui_module("deviceSettings", layer=layer)
    data["segments"] = [_segment(number, layer, **sections)]
    return data


def _models(**blocks: list[str]) -> dict[str, Json]:
    return {
        "segments": [_segment(0)],
        "models": {
            key: {
                "routedInterfaces": [],
                "lan": {"interfaces": [{"name": n} for n in names]},
            }
            for key, names in blocks.items()
        },
    }


def _route_via(interface: str, subinterface: int | None) -> Json:
    action: dict[str, Json] = {"interface": interface}
    if subinterface is not None:
        action["subinterfaceId"] = subinterface
    rule = {
        "name": "Via",
        "match": {},
        "action": {"routeType": "edge2Cloud", "edge2CloudRouteAction": action},
    }
    return {"segments": [_segment(0, rules=[rule])]}


def _rules(found: tuple[Violation, ...]) -> list[str]:
    return [v.rule for v in found]


def test_a_map_entry_key_is_a_member() -> None:
    raw = _ds(loopbacks={"LO1": {"segmentId": 0, "cidrIp": "10.0.0.1"}}, layer="edge")
    assert ("loopback", 0) in provided(DS, raw, EDGE)


def test_a_subinterface_member_is_parent_and_id() -> None:
    raw = _ds(routed=[_ge("GE3", subinterfaces=[10])], layer="edge")
    assert "ge3:10" in provided(DS, raw, EDGE)[("interface", None)]


def test_a_pair_referrer_names_the_subinterface_only_when_numbered() -> None:
    sets = provided(
        DS, _ds(routed=[_ge("GE3", subinterfaces=[10])], layer="edge"), EDGE
    )
    assert violations(QOS, _route_via("GE3", 10), EDGE_QOS, sets, stored=ABSENT) == ()
    assert _rules(
        violations(QOS, _route_via("GE3", 11), EDGE_QOS, sets, stored=ABSENT)
    ) == ["reference_unknown"]
    assert violations(QOS, _route_via("GE3", -1), EDGE_QOS, sets, stored=ABSENT) == ()


def test_an_edge_joins_only_the_block_of_its_model() -> None:
    profile = {"deviceSettings": _models(edge510=["LAN1"], edge6X0=["LAN7"])}
    sets = profile_sets(profile, "edge510")
    assert "lan1" in sets[("interface", None)]
    assert "lan7" not in sets[("interface", None)]


def test_an_unknown_model_joins_every_block_and_gives_no_ports() -> None:
    profile = {"deviceSettings": _models(edge510=["LAN1"], edge6X0=["LAN7"])}
    assert {"lan1", "lan7"} <= profile_sets(profile, "edge9999")[("interface", None)]
    assert port_members("edge9999") == {}


def test_a_legacy_profile_without_models_gives_its_top_level_lists() -> None:
    settings = _ds(lan_interfaces=["LAN2"])
    del settings["models"]
    profile = {"deviceSettings": settings}
    assert "lan2" in profile_sets(profile, "edge510")[("interface", None)]


def test_a_port_row_of_another_family_is_refused_on_an_edge() -> None:
    raw = _ds(routed=[_ge("GE9")], layer="edge")
    found = violations(
        DS, raw, EDGE, port_members("edge510"), stored=ABSENT, whole=True
    )
    assert _rules(found) == ["reference_unknown"]


def test_ports_are_not_judged_without_a_model_or_on_a_profile() -> None:
    raw = _ds(routed=[_ge("GE9")], layer="edge")
    assert violations(DS, raw, EDGE, stored=ABSENT, whole=True) == ()
    profile = _ds(routed=[_ge("GE9")])
    assert violations(DS, profile, PROFILE, stored=ABSENT) == ()


def test_a_profile_never_judges_or_points_at_a_loopback() -> None:
    raw = _ds_segment(0, bgp_neighbor_source="LO1")
    assert violations(DS, raw, PROFILE, stored=ABSENT) == ()
    pointers = located(DS, raw, PROFILE, given={})[1]
    assert not [p for p in pointers if p.set[0] in {"loopback", "source_interface"}]


def test_a_profile_service_naming_a_loopback_is_no_finding() -> None:
    raw = _ds_segment(0, syslog_source="LO1")
    assert violations(DS, raw, PROFILE, stored=ABSENT) == ()


def test_a_field_may_provide_two_sets() -> None:
    raw = _ds(loopbacks={"LO1": {"segmentId": -1}}, layer="edge")
    sets = provided(DS, raw, EDGE)
    assert "lo1" in sets[("loopback", 0)]
    assert "lo1" in sets[("source_interface", None)]


def test_an_edge_judges_a_loopback_it_lacks() -> None:
    raw = _ds_segment(0, bgp_neighbor_source="LO2", layer="edge")
    raw["loopbackInterfaces"] = {"LO1": {"segmentId": 0}}
    assert _rules(violations(DS, raw, EDGE, stored=ABSENT, whole=True)) == [
        "reference_unknown"
    ]


def test_the_sets_only_an_edge_holds() -> None:
    assert edge_held_sets() == {"loopback", "source_interface", "port", "lag_member"}
    assert not judged("port", "edge", {})
    assert judged("port", "edge", {("port", None): frozenset({"ge1"})})
    assert not judged("loopback", "profile", {})
    assert judged("interface", "profile", {})


def test_a_block_present_as_null_is_chosen_and_a_missing_one_is_not() -> None:
    settings: dict[str, Json] = {
        "routedInterfaces": [{"name": "GE1"}],
        "lan": {"interfaces": [{"name": "LAN1"}], "networks": [{"vlanId": 1}]},
        "models": {"edge510": None},
    }
    unchosen = {k: v for k, v in settings.items() if k != "models"}
    assert block_view(settings, "edge510") == unchosen
    assert block_view(settings, "edge6X0") == settings
    assert block_view(settings, None) == settings


def test_a_chosen_block_gives_its_lists() -> None:
    block: dict[str, Json] = {
        "routedInterfaces": [{"name": "GE2"}],
        "lan": {"interfaces": [{"name": "LAN3"}], "networks": None},
    }
    emptied: dict[str, Json] = {"routedInterfaces": None}
    settings: dict[str, Json] = {
        "routedInterfaces": [{"name": "GE1"}],
        "lan": {"interfaces": [], "networks": [{"vlanId": 1}], "visibility": {}},
        "models": {"edge510": block, "edge6X0": emptied},
    }
    assert block_view(settings, "edge510") == {
        "routedInterfaces": [{"name": "GE2"}],
        "lan": {
            "interfaces": [{"name": "LAN3"}],
            "networks": [{"vlanId": 1}],
            "visibility": {},
        },
    }
    emptied_view = block_view(settings, "edge610")
    assert isinstance(emptied_view, dict)
    assert emptied_view["routedInterfaces"] == []


def test_the_ports_of_a_family_include_what_it_also_stores() -> None:
    members = port_members("edge510")[("port", None)]
    assert {"ge1", "lag1", "cell1"} <= members


def _edge_findings(model: str | None) -> list[tuple[str, str, Json | None]]:
    facts = Facts(segments={GLOBAL[0]: SegmentFact(GLOBAL[3], GLOBAL[1], GLOBAL[2])})
    if model is not None:
        facts = replace(facts, models={100: model})
    settings: Json = {"segments": [ds_entry(GLOBAL)], "routedInterfaces": [_ge("GE9")]}
    units = {"deviceSettings": Unit("deviceSettings", 10, 5, settings, {})}
    profile: dict[str, Json] = {"deviceSettings": {"segments": [ds_entry(GLOBAL)]}}
    found = plan_configuration(
        "edge", 100, units, {}, facts, Context(route_services=facts), profile=profile
    )
    return [(f.rule, f.severity, f.data.get("set")) for f in found.findings]


def test_an_edge_plan_judges_its_rows_against_its_models_ports() -> None:
    assert ("reference_unknown", "warning", "port") in _edge_findings("edge510")
    for model in ("edge4100", "edge9999", None):
        assert ("reference_unknown", "warning", "port") not in _edge_findings(model)


def test_a_wired_lan_row_names_a_port_and_a_wireless_one_does_not() -> None:
    raw = _ds(lan_interfaces=["LAN42", "WLAN1"], routed=[], layer="edge")
    found = violations(
        DS, raw, EDGE, port_members("edge5X0"), stored=ABSENT, whole=True
    )
    assert [v.data.get("value") for v in found] == ["LAN42"]


def test_a_pair_referrer_without_its_sibling_names_the_interface() -> None:
    sets = provided(DS, _ds(routed=[_ge("GE3")], layer="edge"), EDGE)
    assert violations(QOS, _route_via("GE3", None), EDGE_QOS, sets, stored=ABSENT) == ()


def _net(vlan: int) -> dict[str, Json]:
    return {"vlanId": vlan, "segmentId": 0, "interfaces": ["LAN1"]}


def _settings(**held: Json) -> dict[str, Json]:
    return {"segments": [_segment(0)], **held}


def test_an_edge_holding_its_own_networks_does_not_provide_the_profiles_other_vlans() -> (  # noqa: E501 (a test's name)
    None
):
    profile = _settings(
        lan={"interfaces": [{"name": "LAN1"}], "networks": [_net(10), _net(20)]}
    )
    edge = _settings(lan={"networks": [_net(10)]})
    vlans = edge_sets(DS, edge, profile, "edge510")[("vlan", None)]
    assert vlans == {10}


def test_a_vlan_only_the_edge_holds_is_provided_whatever_the_block_holds() -> None:
    edge = _settings(lan={"networks": [_net(40)]})
    blocks: list[Json] = [
        {"routedInterfaces": [], "lan": {"networks": [_net(30)]}},
        {"routedInterfaces": [], "lan": {"networks": None}},
        None,
    ]
    for block in blocks:
        profile = _settings(lan={"networks": [_net(20)]}, models={"edge510": block})
        assert edge_sets(DS, edge, profile, "edge510")[("vlan", None)] == {40}


def test_an_edge_with_an_unknown_model_keeps_its_own_sets() -> None:
    profile = _models(edge510=["LAN1"], edge6X0=["LAN7"])
    edge = _settings(routedInterfaces=[_ge("GE9")], lan={"networks": [_net(40)]})
    for model in ("edge9999", None):
        sets = edge_sets(DS, edge, profile, model)
        assert {"ge9", "lan1", "lan7"} <= sets[("interface", None)]
        assert sets[("source_interface", None)] == {"ge9"}
        assert sets[("vlan", None)] == {40}


def test_an_edge_with_no_profile_provides_its_own_sets() -> None:
    edge = _settings(
        routedInterfaces=[_ge("GE3", subinterfaces=[10])],
        loopbackInterfaces={"LO1": {"segmentId": 0, "cidrIp": "10.0.0.1"}},
        lan={"interfaces": [{"name": "LAN2"}], "networks": [_net(40)]},
    )
    found = edge_sets(DS, edge, None, "edge510")
    assert found == {
        **provided(DS, edge, EDGE),
        ("interface", 0): frozenset({"ge3", "ge3:10"}),
        (OVERLAY_SET, None): frozenset(),
    }


def test_overlay_interfaces_are_the_routed_parents_with_wan_overlay() -> None:
    settings = _settings(
        routedInterfaces=[
            {**_ge("GE1", subinterfaces=[10]), "wanOverlay": "AUTO_DISCOVERED"},
            {**_ge("GE2"), "wanOverlay": "USER_DEFINED"},
            {**_ge("GE3"), "wanOverlay": "AUTO_DISCOVERED", "disabled": True},
            {**_ge("GE4"), "wanOverlay": "DISABLED"},
            _ge("GE5"),
        ]
    )
    assert overlay_interfaces(settings) == {"ge1", "ge2"}


def test_a_set_the_view_drops_keeps_its_stored_members() -> None:
    unused = _segment(1, bgp={"filters": [{"id": "F1", "name": "F1", "rules": []}]})
    profile = _settings(segments=[_segment(0), unused])
    sets = edge_sets(DS, _settings(), profile, "edge510")
    assert sets[("segment", None)] == {0, 1}
    assert sets[("segment_name", None)] == {"s0", "s1"}
    assert sets[("bgp_filter", 1)] == {"f1"}


def _lag_ds(*rows: dict[str, Json], ha: str | None = None) -> dict[str, Json]:
    raw = _ds(routed=list(rows), layer="edge")
    if ha is not None:
        raw["ha"] = {"enabled": True, "interface": ha}
    return raw


def _lag(name: str, *members: str) -> dict[str, Json]:
    return {"name": name, "slaveInterfaces": [{"name": m} for m in members]}


def _interface_members(raw: dict[str, Json]) -> frozenset[str]:
    return frozenset(
        str(m) for m in provided(DS, raw, EDGE).get(("interface", None), frozenset())
    )


def test_an_empty_lag_is_not_an_interface_a_rule_can_name() -> None:
    raw = _lag_ds(_ge("GE5"), _lag("LAG1"), _lag("LAG2", "GE5"), ha="LAG1")
    assert _interface_members(raw) == {"lag2"}
    unknown = [
        v.data["value"]
        for v in violations(DS, raw, EDGE, stored=ABSENT, whole=True)
        if v.rule == "reference_unknown"
    ]
    assert unknown == ["LAG1"]


LAG_FACTS: Final = Facts(
    segments={GLOBAL[0]: SegmentFact(GLOBAL[3], GLOBAL[1], GLOBAL[2])},
    models={100: "edge6X0"},
)
LAG_ROWS: Final[list[Json]] = [_ge("GE5"), _ge("GE6"), _lag("LAG1")]


def _matching(port: str) -> dict[str, Json]:
    action: Json = {"allow_or_deny": "allow"}
    return {"name": "Match", "match": {"sInterface": port}, "action": action}


def _lag_edge(rows: list[Json], named: str | None = None) -> dict[str, Json]:
    rules = firewall_entry(GLOBAL)
    if named is not None:
        rules["outbound"] = [_matching(named), *rules["outbound"]]
    settings: Json = {
        "segments": [{"segment": descriptor(GLOBAL)}],
        "routedInterfaces": rows,
        "lan": {"interfaces": [], "networks": []},
    }
    return {"deviceSettings": settings, "firewall": {"segments": [rules]}}


def _lag_profile(block: list[Json] | None) -> dict[str, Json]:
    settings: dict[str, Json] = {"segments": [ds_entry(GLOBAL)]}
    if block is not None:
        settings["models"] = {
            "edge6X0": {"routedInterfaces": block, "lan": {"interfaces": []}}
        }
    return {"deviceSettings": settings}


def _lag_plan(
    stored: dict[str, Json], documents: dict[str, Any], block: list[Json] | None
) -> Plan:
    ids = {"deviceSettings": 10, "firewall": 12}
    units = {m: Unit(m, ids[m], 5, data, {}) for m, data in stored.items()}
    return plan_configuration(
        "edge",
        100,
        units,
        documents,
        LAG_FACTS,
        Context(route_services=LAG_FACTS),
        profile=_lag_profile(block),
    )


def _add_matching(port: str) -> dict[str, Any]:
    rule: Json = {"_op": "add", **_matching(port)}
    return {"firewall": {"segments": {GLOBAL[1]: {"outbound": {"Match": rule}}}}}


def _overridden(*rows: dict[str, Json]) -> list[Json]:
    return [{**row, "override": True} for row in rows]


MEMBER_ROWS: Final[list[Json]] = [_ge("GE5"), _ge("GE6"), _lag("LAG1", "GE5")]
STALE_MEMBER_ROWS: Final[list[Json]] = [*LAG_ROWS[:2], _lag("LAG1", "GE6")]
FIREWALL_SELECTOR_PATH: Final = (
    'segments["Global Segment"].outbound[Match].match.sInterface'
)


@pytest.mark.parametrize(
    ("block", "rows", "member", "available"),
    [
        pytest.param(None, MEMBER_ROWS, "GE5", "GE6", id="own"),
        pytest.param(
            LAG_ROWS,
            _overridden(_ge("GE5"), _ge("GE6"), _lag("LAG1", "GE5")),
            "GE5",
            "GE6",
            id="overridden-empty-profile-lag",
        ),
        pytest.param(MEMBER_ROWS, STALE_MEMBER_ROWS, "GE5", "GE6", id="inherited"),
        pytest.param(
            MEMBER_ROWS,
            [*LAG_ROWS[:2], *_overridden(_lag("LAG1", "GE6"))],
            "GE6",
            "GE5",
            id="overridden-profile-member",
        ),
    ],
)
def test_a_selector_naming_a_lag_member_is_refused_naming_its_lag(
    block: list[Json] | None, rows: list[Json], member: str, available: str
) -> None:
    plan = _lag_plan(_lag_edge(rows), _add_matching(member), block)
    assert plan.rounds == ()
    (refused,) = refusals(plan.findings)
    assert refused.rule == "lag_member_named"
    assert refused.unit == Path((FieldStep("firewall"),))
    assert render(refused.path, FW, "wire") == FIREWALL_SELECTOR_PATH
    assert (refused.data["value"], refused.data["lag"]) == (member, "LAG1")
    assert "name LAG1 instead" in str(refused.data["why"])
    for selector in (available, "LAG1"):
        accepted = _lag_plan(_lag_edge(rows), _add_matching(selector), block)
        assert refusals(accepted.findings) == ()
        assert accepted.rounds


def test_an_inherited_lag_row_runs_the_profiles_members_for_rules_and_flags() -> None:
    rows = MEMBER_ROWS
    sets = edge_sets(
        DS,
        _lag_edge(rows)["deviceSettings"],
        _lag_profile(LAG_ROWS)["deviceSettings"],
        "edge6X0",
    )
    assert {"ge5", "ge6"} <= sets[("interface", None)]
    assert "lag1" not in sets[("interface", None)]
    assert not sets.get(("lag_member", None))
    documents: dict[str, Any] = {
        **_add_matching("GE5"),
        "deviceSettings": {"routedInterfaces": {"GE6": {"advertise": True}}},
    }
    plan = _lag_plan(_lag_edge(rows), documents, LAG_ROWS)
    assert refusals(plan.findings) == ()
    found: list[Any] = [
        s.data
        for each in plan.rounds
        for s in each
        if isinstance(s, ModuleStep) and s.module == "deviceSettings"
    ]
    (written,) = found
    assert [r.get("slave") for r in written["routedInterfaces"]] == [None] * 3


def test_a_stored_rule_naming_a_lag_member_the_document_restates_is_a_warning() -> None:
    stored = _lag_edge([*LAG_ROWS[:2], _lag("LAG1", "GE5")], named="GE5")
    restated: Json = {"match": {"sInterface": "GE5"}}
    documents = {
        "firewall": {"segments": {GLOBAL[1]: {"outbound": {"Match": restated}}}}
    }
    plan = _lag_plan(stored, documents, None)
    assert refusals(plan.findings) == ()
    (finding,) = (f for f in plan.findings if f.rule == "lag_member_named")
    assert finding.severity == "warning"


def test_a_save_moving_a_port_into_a_lag_a_stored_rule_names_is_refused() -> None:
    stored = _lag_edge(list(LAG_ROWS), named="GE5")
    moved: Json = {"slaveInterfaces": [{"name": "GE5"}]}
    documents = {"deviceSettings": {"routedInterfaces": {"LAG1": moved}}}
    plan = _lag_plan(stored, documents, None)
    assert plan.rounds == ()
    (refused,) = refusals(plan.findings)
    assert (refused.rule, refused.data["lag"]) == ("lag_member_named", "LAG1")


def test_a_lag_row_is_still_an_interface_a_member_list_can_name() -> None:
    raw = _lag_ds(_ge("GE5"), _lag("LAG1", "GE5"))
    assert violations(DS, raw, EDGE, stored=ABSENT, whole=True) == ()


def test_a_routed_row_belongs_to_its_segment() -> None:
    settings: Json = {"routedInterfaces": [{"name": "GE2", "segmentId": 2}]}
    assert interface_segments(settings) == {"ge2": frozenset({2})}


def test_a_subinterface_belongs_to_its_own_segment() -> None:
    settings: Json = {
        "routedInterfaces": [
            {
                "name": "GE2",
                "segmentId": 2,
                "subinterfaces": [{"subinterfaceId": 5, "segmentId": 3}],
            }
        ]
    }
    assert interface_segments(settings) == {
        "ge2": frozenset({2}),
        "ge2:5": frozenset({3}),
    }


def test_a_lan_port_belongs_to_every_segment_of_its_vlans() -> None:
    settings: Json = {
        "lan": {
            "interfaces": [{"name": "GE3", "vlanIds": [41, 42]}],
            "networks": [
                {"vlanId": 41, "segmentId": 1},
                {"vlanId": 42, "segmentId": 2},
            ],
        },
        "loopbackInterfaces": {"LO1": {"segmentId": 2}},
    }
    assert interface_segments(settings) == {
        "ge3": frozenset({1, 2}),
        "lo1": frozenset({2}),
    }
