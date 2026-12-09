from collections.abc import Mapping
from typing import Any, Final, cast

import ui_bases
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.contracts import ModuleStep
from pyvelo.engine.facts import Facts, SegmentFact
from pyvelo.engine.findings import refusals
from pyvelo.engine.paths import FieldStep, Path, render
from pyvelo.engine.records import Context
from pyvelo.engine.schedule import Plan
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from segment_helpers import GLOBAL, descriptor, ds_entry, qos_entry

type Raw = dict[str, Any]

CONFIG: Final = 100
IDS: Final = {"deviceSettings": 10, "QOS": 11, "firewall": 12, "WAN": 13}
PROBE: Final = "88888888-8888-4888-8888-888888888888"
FACTS: Final = Facts(
    segments={GLOBAL[0]: SegmentFact(GLOBAL[3], GLOBAL[1], GLOBAL[2])},
    models={CONFIG: "edge6X0"},
)
PROFILE: Final[Raw] = {
    "deviceSettings": ui_bases.ui_module("deviceSettings", [ds_entry(GLOBAL)])
}
SEGMENT: Final = GLOBAL[1]
DELETE: Final[Raw] = {"_op": "delete"}


def _uuid(n: int) -> str:
    return f"{n:08x}-0000-4000-8000-{n:012x}"


def _subinterface(subinterface: int) -> Raw:
    return {
        "subinterfaceId": subinterface,
        "segmentId": -1,
        "vlanId": None,
        "subinterfaceType": "SUB_INTERFACE",
    }


def _give_subinterfaces(rows: list[Raw], given: Mapping[str, list[int]]) -> None:
    for row in rows:
        if row["name"] in given:
            row["subinterfaces"] = [_subinterface(i) for i in given[row["name"]]]


def _merged(held: Raw, given: Mapping[str, Any]) -> Raw:
    for key, value in given.items():
        if isinstance(value, Mapping) and isinstance(held.get(key), dict):
            _merged(held[key], value)
        else:
            held[key] = value
    return held


def _network(vlan: int) -> Raw:
    return {"name": f"v{vlan}", "vlanId": vlan, "segmentId": 0}


def _edge(
    *,
    subinterfaces: Mapping[str, list[int]] | None = None,
    vlans: list[int] | None = None,
    probes: bool = False,
    qos: list[Raw] | None = None,
    firewall: list[Raw] | None = None,
) -> Raw:
    segment = ui_bases.ui_segment_entry(
        "deviceSettings", descriptor(GLOBAL), layer="edge"
    )
    if probes:
        probe = {
            "name": "p",
            "logicalId": PROBE,
            "destinationIp": "10.9.9.9",
            "frequencySeconds": 5,
            "threshold": 3,
            "vlanId": -1,
        }
        segment["routes"]["icmpProbes"] = [probe]
    settings = ui_bases.ui_module("deviceSettings", [segment], layer="edge")
    _give_subinterfaces(settings["routedInterfaces"], subinterfaces or {})
    for row in settings["routedInterfaces"]:
        if "subinterfaces" in row:
            row["override"] = True
    settings["lan"]["networks"] = [_network(v) for v in vlans or []]
    fw = ui_bases.ui_segment_entry("firewall", descriptor(GLOBAL), layer="edge")
    fw["outbound"] = [*(firewall or []), *fw["outbound"]]
    rules = ui_bases.ui_segment_entry("QOS", descriptor(GLOBAL), layer="edge")
    rules["rules"] = [
        {"ruleLogicalId": _uuid(0xD0 + n), **rule} for n, rule in enumerate(qos or [])
    ]
    return {
        "deviceSettings": settings,
        "QOS": ui_bases.ui_module("QOS", [rules], layer="edge"),
        "firewall": ui_bases.ui_module("firewall", [fw], layer="edge"),
    }


def _route_via(interface: str, subinterface: int) -> list[Raw]:
    action = {"interface": interface, "subinterfaceId": subinterface}
    return [_qos_rule(action={"edge2CloudRouteAction": action})]


def _watching(probe: str) -> list[Raw]:
    return [_qos_rule(action={"edge2CloudRouteAction": {"icmpLogicalId": probe}})]


def _qos_rule(**held: Any) -> Raw:
    rule = ui_bases.ui_new_rule("QOS", "rules", "Via", layer="edge")
    rule["action"]["routeType"] = "edge2Cloud"
    return _merged(rule, held)


def _matching(**match: Any) -> list[Raw]:
    action = {"allow_or_deny": "allow"}
    return [{"name": "Match", "match": match, "action": action}]


def _drop_subinterface(interface: str, subinterface: int) -> Raw:
    subinterfaces = {"subinterfaces": {str(subinterface): DELETE}}
    return {"routedInterfaces": {interface: subinterfaces}}


def _drop_vlan(vlan: int) -> Raw:
    return {"lan": {"networks": {str(vlan): DELETE}}}


def _add_vlan(vlan: int) -> Raw:
    return {"lan": {"networks": {str(vlan): {"_op": "add", **_network(vlan)}}}}


def _drop_probe() -> Raw:
    probes = {"icmpProbes": {"p": DELETE}}
    return {"segments": {SEGMENT: {"routes": probes}}}


def _add_probe() -> Raw:
    probe = {
        "_op": "add",
        "name": "p",
        "logical_id": PROBE,
        "destination_ip": "10.9.9.9",
        "frequency_seconds": 5,
        "threshold": 3,
        "vlan_id": -1,
    }
    return {"segments": {SEGMENT: {"routes": {"icmpProbes": {"p": probe}}}}}


def _add_watching_rule() -> Raw:
    (rule,) = _watching(PROBE)
    return {"segments": {SEGMENT: {"rules": {"Via": {"_op": "add", **rule}}}}}


def _drop_rule(name: str = "Via") -> Raw:
    return {"segments": {SEGMENT: {"rules": {name: DELETE}}}}


def _drop_firewall_rule() -> Raw:
    return {"segments": {SEGMENT: {"outbound": {"Match": DELETE}}}}


def _add_firewall_rule(**match: Any) -> Raw:
    (rule,) = _matching(**match)
    return {"segments": {SEGMENT: {"outbound": {"Match": {"_op": "add", **rule}}}}}


def _plan(
    stored: Mapping[str, Any],
    documents: Mapping[str, Any],
    *,
    kind: Any = "edge",
    profile: Mapping[str, Any] | None = PROFILE,
) -> Plan:
    units = {m: Unit(m, IDS[m], 5, data, {}) for m, data in stored.items()}
    return plan_configuration(
        kind,
        CONFIG,
        units,
        documents,
        FACTS,
        Context(route_services=FACTS),
        profile=profile,
    )


def _rounds(plan: Plan) -> list[list[str]]:
    assert refusals(plan.findings) == ()
    return [
        [s.module if isinstance(s, ModuleStep) else s.method for s in each]
        for each in plan.rounds
    ]


def _refused_rules(plan: Plan) -> list[str]:
    assert plan.rounds == ()
    return [f.rule for f in refusals(plan.findings)]


def test_a_removed_subinterface_waits_for_the_rule_that_routes_through_it() -> None:
    plan = _plan(
        stored=_edge(subinterfaces={"GE3": [10]}, qos=_route_via("GE3", 10)),
        documents={
            "deviceSettings": _drop_subinterface("GE3", 10),
            "QOS": _drop_rule(),
        },
    )
    assert _rounds(plan) == [["QOS"], ["deviceSettings"]]


def test_a_removed_vlan_waits_for_the_firewall_rule_matching_it() -> None:
    plan = _plan(
        stored=_edge(vlans=[20], firewall=_matching(svlan=20)),
        documents={"deviceSettings": _drop_vlan(20), "firewall": _drop_firewall_rule()},
    )
    assert _rounds(plan) == [["firewall"], ["deviceSettings"]]


def test_a_removed_probe_waits_for_the_rule_that_watches_it() -> None:
    plan = _plan(
        stored=_edge(probes=True, qos=_watching(PROBE)),
        documents={"deviceSettings": _drop_probe(), "QOS": _drop_rule()},
    )
    assert _rounds(plan) == [["QOS"], ["deviceSettings"]]


def test_a_rule_watching_a_stored_probe_is_one_qos_write() -> None:
    plan = _plan(stored=_edge(probes=True), documents={"QOS": _add_watching_rule()})
    assert _rounds(plan) == [["QOS"]]


def test_an_added_probe_goes_before_the_rule_watching_it() -> None:
    plan = _plan(
        stored=_edge(),
        documents={"deviceSettings": _add_probe(), "QOS": _add_watching_rule()},
    )
    assert _rounds(plan) == [["deviceSettings"], ["QOS"]]


def test_a_removed_vlan_a_kept_rule_still_names_is_refused() -> None:
    plan = _plan(
        stored=_edge(vlans=[20], firewall=_matching(svlan=20)),
        documents={"deviceSettings": _drop_vlan(20)},
    )
    assert _refused_rules(plan) == ["reference_unknown"]


def test_an_added_vlan_goes_a_round_before_the_rule_matching_it() -> None:
    plan = _plan(
        stored=_edge(vlans=[]),
        documents={
            "deviceSettings": _add_vlan(30),
            "firewall": _add_firewall_rule(svlan=30),
        },
    )
    assert _rounds(plan) == [["deviceSettings"], ["firewall"]]


def test_a_port_converted_to_switched_keeps_its_rule_in_one_round() -> None:
    lan = {"interfaces": [{"name": "GE3", "type": "wired"}]}
    plan = _plan(
        stored=_edge(qos=[_qos_rule(match={"sInterface": "GE3"})]),
        documents={"deviceSettings": {"routedInterfaces": {"GE3": DELETE}, "lan": lan}},
    )
    assert _rounds(plan) == [["deviceSettings"]]


def test_a_profile_write_naming_a_loopback_is_never_held() -> None:
    neighbour = {
        "_op": "add",
        "neighbor_ip": "10.0.0.2",
        "neighbor_as": "65000",
        "source_interface": "LO1",
    }
    bgp = {"bgp": {"neighbors": {"10.0.0.2": neighbour}}}
    plan = _plan(
        stored=PROFILE,
        documents={"deviceSettings": {"segments": {SEGMENT: bgp}}},
        kind="profile",
        profile=None,
    )
    assert _rounds(plan) == [["deviceSettings"]]


def test_a_rule_moved_to_another_subinterface_of_its_port_is_one_qos_write() -> None:
    moved = {"action": {"edge2CloudRouteAction": {"subinterfaceId": 11}}}
    plan = _plan(
        stored=_edge(subinterfaces={"GE3": [10, 11]}, qos=_route_via("GE3", 10)),
        documents={"QOS": {"segments": {SEGMENT: {"rules": {"Via": moved}}}}},
    )
    assert _rounds(plan) == [["QOS"]]


def test_a_subinterface_given_another_vlan_is_one_settings_write() -> None:
    stored = _edge(subinterfaces={"GE3": [10]})
    stored["deviceSettings"]["routedInterfaces"][0]["subinterfaces"][0]["vlanId"] = 100
    retagged = {"subinterfaces": {"10": {"vlan_id": 101}}}
    plan = _plan(
        stored=stored,
        documents={"deviceSettings": {"routedInterfaces": {"GE3": retagged}}},
    )
    assert _rounds(plan) == [["deviceSettings"]]


def _looped(*, neighbour: bool = False) -> Raw:
    stored = _edge()
    settings = stored["deviceSettings"]
    settings["loopbackInterfaces"] = {"LO1": {"cidrIp": "10.255.1.1", "segmentId": 0}}
    if neighbour:
        held = {
            "neighborIp": "10.0.0.2",
            "neighborAS": "65000",
            "sourceInterface": "LO1",
        }
        settings["segments"][0]["bgp"] = {"neighbors": [held]}
    return stored


def test_an_edge_neighbour_and_collector_naming_its_loopback_are_one_write() -> None:
    neighbour = {
        "_op": "add",
        "neighbor_ip": "10.0.0.2",
        "neighbor_as": "65000",
        "source_interface": "LO1",
    }
    collector = {"host": "10.0.0.5", "protocol": "UDP", "port": 514}
    syslog = {"enabled": True, "collectors": [{**collector, "sourceInterface": "LO1"}]}
    sections = {"bgp": {"neighbors": {"10.0.0.2": neighbour}}, "syslog": syslog}
    plan = _plan(
        stored=_looped(),
        documents={"deviceSettings": {"segments": {SEGMENT: sections}}},
    )
    assert _rounds(plan) == [["deviceSettings"]]


def test_a_loopback_and_the_neighbour_naming_it_go_in_one_write() -> None:
    dropped = {"bgp": {"neighbors": {"10.0.0.2": DELETE}}}
    plan = _plan(
        stored=_looped(neighbour=True),
        documents={
            "deviceSettings": {
                "loopbackInterfaces": {"LO1": DELETE},
                "segments": {SEGMENT: dropped},
            }
        },
    )
    assert _rounds(plan) == [["deviceSettings"]]


def test_an_edge_given_a_port_of_its_family_is_one_write() -> None:
    stored = _edge()
    held: list[Raw] = stored["deviceSettings"]["routedInterfaces"]
    held[:] = [row for row in held if row["name"] != "GE4"]
    rows = [{"name": row["name"]} for row in held]
    rows.insert(1, {"name": "GE4"})
    plan = _plan(
        stored=stored, documents={"deviceSettings": {"routedInterfaces": rows}}
    )
    assert _rounds(plan) == [["deviceSettings"]]
    (step,) = [s for each in plan.rounds for s in each if isinstance(s, ModuleStep)]
    assert isinstance(step.data, dict)
    written = cast("list[Raw]", step.data["routedInterfaces"])
    assert [row["name"] for row in written] == [row["name"] for row in rows]
    assert written[0] == held[0]


def _profile_with(
    *,
    networks: list[Raw] | None = None,
    subinterfaces: Mapping[str, list[int]] | None = None,
) -> Raw:
    settings = ui_bases.ui_module("deviceSettings", [ds_entry(GLOBAL)])
    if networks is not None:
        settings["lan"]["networks"] = networks
    block = settings["models"]["edge6X0"]
    _give_subinterfaces(block["routedInterfaces"], subinterfaces or {})
    return {"deviceSettings": settings}


def _profile_port(name: str) -> Raw:
    block = ui_bases.ui_profile()["deviceSettings"]["models"]["edge6X0"]
    (port,) = [p for p in block["lan"]["interfaces"] if p["name"] == name]
    return port


def test_an_edge_dropping_a_subinterface_its_profile_also_has_keeps_the_route() -> None:
    stored = _edge(subinterfaces={"GE3": [10]}, qos=_route_via("GE3", 10))
    del stored["deviceSettings"]["routedInterfaces"][0]["override"]
    plan = _plan(
        stored=stored,
        documents={"deviceSettings": _drop_subinterface("GE3", 10)},
        profile=_profile_with(subinterfaces={"GE3": [10]}),
    )
    assert _rounds(plan) == [["deviceSettings"]]


def test_an_edge_dropping_a_port_row_its_profile_also_has_keeps_the_rule() -> None:
    stored = _edge(qos=[_qos_rule(match={"sInterface": "GE2"})])
    stored["deviceSettings"]["lan"]["interfaces"] = [_profile_port("GE2")]
    plan = _plan(
        stored=stored,
        documents={"deviceSettings": {"lan": {"interfaces": {"GE2": DELETE}}}},
        profile=_profile_with(),
    )
    assert _rounds(plan) == [["deviceSettings"]]


def test_an_edge_dropping_a_network_its_selector_names_is_refused_although_the_profile_holds_it() -> (  # noqa: E501 (a test's name)
    None
):
    plan = _plan(
        stored=_edge(vlans=[20, 30], firewall=_matching(svlan=20)),
        documents={"deviceSettings": _drop_vlan(20)},
        profile=_profile_with(networks=[_network(20)]),
    )
    (found,) = refusals(plan.findings)
    assert (found.rule, found.data) == (
        "reference_unknown",
        {"set": "vlan", "value": 20},
    )
    assert found.unit == Path((FieldStep("firewall"),))
    rendered = render(found.path, schema_of(MODULE_ROOTS["firewall"]), "wire")
    assert rendered == 'segments["Global Segment"].outbound[Match].match.svlan'


def _without_networks(stored: Raw) -> Raw:
    del stored["deviceSettings"]["lan"]["networks"]
    return stored


def test_a_profile_vlan_hidden_by_an_edge_list_waits_for_the_rule_naming_it() -> None:
    plan = _plan(
        stored=_without_networks(_edge(firewall=_matching(svlan=20))),
        documents={"deviceSettings": _add_vlan(10), "firewall": _drop_firewall_rule()},
        profile=_profile_with(networks=[_network(20)]),
    )
    assert _rounds(plan) == [["firewall"], ["deviceSettings"]]


def test_a_profile_subinterface_an_edge_stops_hiding_goes_before_its_route() -> None:
    stored = _edge(subinterfaces={"GE3": [10]})
    (rule,) = _route_via("GE3", 20)
    plan = _plan(
        stored=stored,
        documents={
            "deviceSettings": {"routedInterfaces": {"GE3": {"override": False}}},
            "QOS": {"segments": {SEGMENT: {"rules": {"Via": {"_op": "add", **rule}}}}},
        },
        profile=_profile_with(subinterfaces={"GE3": [20]}),
    )
    assert _rounds(plan) == [["deviceSettings"], ["QOS"]]


def test_a_rule_naming_a_profile_vlan_the_edge_runs_is_one_write() -> None:
    plan = _plan(
        stored=_without_networks(_edge()),
        documents={"firewall": _add_firewall_rule(svlan=20)},
        profile=_profile_with(networks=[_network(20)]),
    )
    assert _rounds(plan) == [["firewall"]]


GOLD: Final = "00000000-0000-4000-8000-0000000000c1"
SILVER: Final = "00000000-0000-4000-8000-0000000000c2"
LINK: Final = "00000000-0000-4000-8000-0000000000a1"
BRONZE: Final = "00000000-0000-4000-8000-0000000000c3"
OTHER_LINK: Final = "00000000-0000-4000-8000-0000000000a2"


def _class(name: str, class_id: str) -> Raw:
    (held,) = ui_bases.ui_wan_link()["classesOfService"]["classesOfService"]
    return held | {
        "name": name,
        "id": class_id,
        "dscpTags": [],
        "bandwidthPct": 50,
        "defaultClassOfService": False,
    }


def _link(
    logical_id: str, internal_id: str, name: str, interface: str, classes: list[Raw]
) -> Raw:
    link = ui_bases.ui_wan_link()
    link["classesOfService"]["classesOfService"] = classes
    return link | {
        "logicalId": logical_id,
        "internalId": internal_id,
        "name": name,
        "interfaces": [interface],
    }


def _wan(*classes: Raw) -> Raw:
    return {"links": [_link(_uuid(0xB1), LINK, "MPLS", "GE3", list(classes))]}


def _via_class(class_id: str) -> list[Raw]:
    action = {"linkInternalLogicalId": LINK, "linkCosLogicalId": class_id}
    return [_qos_rule(action={"edge2CloudRouteAction": action})]


def _add_rule_via_class(class_id: str) -> Raw:
    (rule,) = _via_class(class_id)
    return {"segments": {SEGMENT: {"rules": {"Via": {"_op": "add", **rule}}}}}


def _classes(statement: Raw) -> Raw:
    cos = {"classesOfService": {"classesOfService": statement}}
    return {"links": {"MPLS": cos}}


def _edge_with_wan(*classes: Raw, qos: list[Raw] | None = None) -> Raw:
    return {**_edge(qos=qos), "WAN": _wan(*classes)}


def test_a_rule_naming_a_stored_class_is_one_qos_write() -> None:
    plan = _plan(
        stored=_edge_with_wan(_class("Gold", GOLD)),
        documents={"QOS": _add_rule_via_class(GOLD)},
    )
    assert _rounds(plan) == [["QOS"]]


def test_a_rule_naming_a_class_no_link_holds_is_refused() -> None:
    plan = _plan(
        stored=_edge_with_wan(_class("Gold", GOLD)),
        documents={"QOS": _add_rule_via_class(SILVER)},
    )
    assert _refused_rules(plan) == ["reference_unknown"]


def test_a_removed_class_a_kept_rule_still_names_is_refused() -> None:
    plan = _plan(
        stored=_edge_with_wan(
            _class("Gold", GOLD), _class("Silver", SILVER), qos=_via_class(SILVER)
        ),
        documents={"WAN": _classes({"Silver": DELETE})},
    )
    assert _refused_rules(plan) == ["reference_unknown"]


def test_an_added_class_goes_a_round_before_the_rule_naming_it() -> None:
    added = {"Silver": {"_op": "add", **_class("Silver", SILVER)}}
    plan = _plan(
        stored=_edge_with_wan(_class("Gold", GOLD)),
        documents={"WAN": _classes(added), "QOS": _add_rule_via_class(SILVER)},
    )
    assert _rounds(plan) == [["WAN"], ["QOS"]]


def test_a_removed_class_waits_for_the_rule_that_names_it() -> None:
    plan = _plan(
        stored=_edge_with_wan(
            _class("Gold", GOLD), _class("Silver", SILVER), qos=_via_class(SILVER)
        ),
        documents={"WAN": _classes({"Silver": DELETE}), "QOS": _drop_rule()},
    )
    assert _rounds(plan) == [["QOS"], ["WAN"]]


def test_a_profile_rule_naming_a_class_is_refused_as_profiles_hold_no_links() -> None:
    stored = {**PROFILE, "QOS": {"segments": [qos_entry(GLOBAL)]}, "WAN": {}}
    plan = _plan(
        stored=stored,
        documents={"QOS": _add_rule_via_class(GOLD)},
        kind="profile",
        profile=None,
    )
    assert _refused_rules(plan) == ["reference_unknown"]


def _two_links(on_first: Raw, on_other: Raw, qos: list[Raw] | None = None) -> Raw:
    wan = _wan(on_first)
    other = _link(_uuid(0xB2), OTHER_LINK, "Cable", "GE4", [on_other])
    return {**_edge(qos=qos), "WAN": {"links": [*wan["links"], other]}}


def _add_rule(link: str, class_id: str) -> Raw:
    action = {"linkInternalLogicalId": link, "linkCosLogicalId": class_id}
    rule = _qos_rule(action={"edge2CloudRouteAction": action})
    return {"segments": {SEGMENT: {"rules": {"Via": {"_op": "add", **rule}}}}}


def test_a_rule_naming_a_class_of_another_link_than_its_own_is_refused() -> None:
    plan = _plan(
        stored=_two_links(_class("Gold", GOLD), _class("Silver", SILVER)),
        documents={"QOS": _add_rule(LINK, SILVER)},
    )
    assert _refused_rules(plan) == ["reference_unknown"]


def test_a_rule_naming_a_class_of_its_chosen_link_is_one_qos_write() -> None:
    plan = _plan(
        stored=_two_links(_class("Gold", GOLD), _class("Silver", SILVER)),
        documents={"QOS": _add_rule(OTHER_LINK, SILVER)},
    )
    assert _rounds(plan) == [["QOS"]]


def test_a_rule_on_the_auto_link_naming_a_class_of_any_link_is_one_qos_write() -> None:
    plan = _plan(
        stored=_two_links(_class("Gold", GOLD), _class("Silver", SILVER)),
        documents={"QOS": _add_rule("auto", SILVER)},
    )
    assert _rounds(plan) == [["QOS"]]


def test_a_class_added_on_the_chosen_link_goes_a_round_before_the_rule() -> None:
    added = {"Silver": {"_op": "add", **_class("Silver", SILVER)}}
    plan = _plan(
        stored=_two_links(_class("Gold", GOLD), _class("Bronze", BRONZE)),
        documents={
            "WAN": {
                "links": {"Cable": {"classesOfService": {"classesOfService": added}}}
            },
            "QOS": _add_rule(OTHER_LINK, SILVER),
        },
    )
    assert _rounds(plan) == [["WAN"], ["QOS"]]
