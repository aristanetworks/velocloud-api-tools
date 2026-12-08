import copy
from typing import Annotated, Any, Final

import pytest
import ui_bases
from pydantic import MISSING, Field
from pyvelo.client.models.configuration.device_settings.routed_interface import (
    RoutedInterfaceOspf,
)
from pyvelo.client.models.configuration.firewall import FirewallData
from pyvelo.core.base import VcoModel
from pyvelo.engine.annotations import Related, UsedOnlyWhen
from pyvelo.engine.configuration import judge_save
from pyvelo.engine.diff import Set
from pyvelo.engine.document import Context, plan_edits, read_document
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import ABSENT, Json
from pyvelo.engine.layers import misplaced
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.validate import Violation, judge, provided, too_many, violations
from ui_shape import Layer

DS: Final = schema_of(MODULE_ROOTS["deviceSettings"])
PROFILE: Final = Scope(layer="profile", module="deviceSettings")
EDGE: Final = Scope(layer="edge", module="deviceSettings")
FW: Final = schema_of(FirewallData)
FW_EDGE: Final = Scope(layer="edge", module="firewall")
UNIT: Final = Path((FieldStep("deviceSettings"),))
DNS_STUBS: Final[dict[str, Any]] = {
    "primaryProvider": {"ref": "deviceSettings:dns:primaryProvider"},
    "backupProvider": {"ref": "deviceSettings:dns:backupProvider"},
    "privateProviders": {"ref": "deviceSettings:dns:privateProviders"},
    "localDNS": [],
}
STORED_MULTICAST: Final[dict[str, Any]] = {
    "enabled": False,
    "igmpHostQueryIntervalSeconds": None,
    "igmpMaxQueryResponse": None,
    "pimKeepAliveTimerSeconds": None,
    "pimOnWanOverlay": {
        "enabled": False,
        "sourceCidrIp": None,
        "sourceInterface": None,
        "type": "SOURCE_IP",
    },
    "pimPruneIntervalSeconds": None,
    "rp": {"staticGroups": [], "type": "STATIC"},
}


def _segment(number: int, layer: Layer = "profile", **sections: Any) -> dict[str, Any]:
    descriptor = {"segmentId": number, "name": f"S{number}", "type": "REGULAR"}
    entry = ui_bases.ui_segment_entry("deviceSettings", descriptor, layer=layer)
    entry.update(sections)
    return entry


def _areas(ids: list[int]) -> dict[str, Any]:
    return {"enabled": True, "areas": [{"id": i, "name": f"a{i}"} for i in ids]}


def _interface(routed: dict[str, Any]) -> Json:
    ospf = dict(routed)
    row = ui_bases.ui_routed("GE3")
    if "segmentId" in ospf:
        row["segmentId"] = ospf.pop("segmentId")
    row["ospf"] = {**row["ospf"], **ospf}
    return row


def _ds(
    profile_areas: dict[int, list[int]] | None = None,
    routed: dict[str, Any] | None = None,
    layer: Layer = "profile",
) -> dict[str, Json]:
    areas = profile_areas or {}
    raw: dict[str, Json] = ui_bases.ui_module(
        "deviceSettings",
        [_segment(n, layer, ospf=_areas(ids)) for n, ids in areas.items()],
        layer=layer,
    )
    if routed is not None:
        raw["routedInterfaces"] = [_interface(routed)]
    return raw


def _edge(routed: dict[str, Any], *, segments: list[Any] | None = None) -> Json:
    raw: dict[str, Json] = ui_bases.ui_module("deviceSettings", [], layer="edge")
    raw["routedInterfaces"] = [_interface(routed)]
    raw["segments"] = segments if segments is not None else [_segment(0, "edge")]
    return raw


def _edge_module(*segments: dict[str, Any]) -> dict[str, Any]:
    return ui_bases.ui_module("deviceSettings", list(segments), layer="edge")


def _rules(found: tuple[Violation, ...]) -> list[str]:
    return [v.rule for v in found]


def _profile_rules(raw: Json) -> list[str]:
    return _rules(violations(DS, raw, PROFILE, stored=ABSENT))


def test_an_inactive_field_is_not_judged() -> None:
    raw = _ds(profile_areas={0: [1]}, routed={"enabled": False, "area": [5]})
    assert violations(DS, raw, PROFILE, stored=ABSENT) == ()


def test_an_inactive_field_keeps_no_rule_of_its_own() -> None:
    raw = _ds(profile_areas={0: [1]}, routed={"enabled": False, "area": [5, 6]})
    assert violations(DS, raw, PROFILE, stored=ABSENT) == ()


def test_an_active_area_names_an_area_of_its_interfaces_segment() -> None:
    raw = _ds(
        profile_areas={0: [1], 1: [7]},
        routed={"enabled": True, "area": [7], "segmentId": 0},
    )
    found = violations(DS, raw, PROFILE, stored=ABSENT)
    assert _rules(found) == ["reference_unknown"]
    assert found[0].data == {"set": "ospf_area", "value": 7}


def test_an_area_of_the_interfaces_own_segment_is_valid() -> None:
    raw = _ds(
        profile_areas={0: [1], 1: [7]},
        routed={"enabled": True, "area": [7], "segmentId": 1},
    )
    assert violations(DS, raw, PROFILE, stored=ABSENT) == ()


def test_minus_one_reads_as_the_global_segment() -> None:
    raw = _ds(
        profile_areas={0: [1]}, routed={"enabled": True, "area": [1], "segmentId": -1}
    )
    assert violations(DS, raw, PROFILE, stored=ABSENT) == ()


def test_a_v6_area_names_a_v6_area() -> None:
    v6 = {"v6Detail": {"areas": [{"id": 9}]}}
    raw: dict[str, Any] = {
        "segments": [_segment(0, ospf={**_areas([1]), **v6})],
        "routedInterfaces": [
            {
                "name": "GE3",
                "segmentId": 0,
                "v6Detail": {"ospf": {"enabled": True, "area": [1]}},
            }
        ],
    }
    assert _profile_rules(raw) == ["reference_unknown"]
    raw["routedInterfaces"][0]["v6Detail"]["ospf"]["area"] = [9]
    assert _profile_rules(raw) == []


def test_a_subinterface_area_is_judged_only_for_a_sub_interface() -> None:
    sub: dict[str, Any] = {
        "subinterfaceId": 10,
        "segmentId": 1,
        "ospf": {"enabled": True, "area": [7]},
    }
    raw: dict[str, Any] = {
        "segments": [_segment(0, ospf=_areas([1])), _segment(1, ospf=_areas([2]))],
        "routedInterfaces": [{"name": "GE3", "segmentId": 0, "subinterfaces": [sub]}],
    }
    assert _profile_rules(raw) == []
    sub["subinterfaceType"] = "SUB_INTERFACE"
    assert _profile_rules(raw) == ["reference_unknown"]
    sub["ospf"]["area"] = [2]
    assert _profile_rules(raw) == []


def test_a_lan_network_area_names_an_area_of_its_segment() -> None:
    network: dict[str, Any] = {"segmentId": 1, "ospf": {"enabled": True, "area": 1}}
    raw: dict[str, Any] = {
        "segments": [_segment(0, ospf=_areas([1])), _segment(1, ospf=_areas([2]))],
        "lan": {"networks": [network]},
    }
    assert _profile_rules(raw) == ["reference_unknown"]
    network["ospf"]["area"] = 2
    assert _profile_rules(raw) == []


def test_an_edge_names_its_profiles_areas() -> None:
    sets = provided(DS, _ds(profile_areas={0: [1]}), PROFILE)
    edge = _edge(routed={"enabled": True, "area": [1], "segmentId": 0})
    assert violations(DS, edge, EDGE, sets, stored=ABSENT) == ()


def test_an_edge_naming_no_area_of_its_profile_is_found() -> None:
    sets = provided(DS, _ds(profile_areas={0: [1]}), PROFILE)
    edge = _edge(routed={"enabled": True, "area": [9], "segmentId": 0})
    assert _rules(violations(DS, edge, EDGE, sets, stored=ABSENT)) == [
        "reference_unknown"
    ]


def test_an_edge_without_its_profile_judges_no_profile_reference() -> None:
    edge = _edge(routed={"enabled": True, "area": [9], "segmentId": 0})
    assert violations(DS, edge, EDGE, stored=ABSENT) == ()


def test_an_edge_save_judges_against_its_profiles_areas() -> None:
    stored = {"deviceSettings": _edge(routed={"enabled": False, "area": [0]})}
    ends = {"deviceSettings": _edge(routed={"enabled": True, "area": [9]})}
    profile = {"deviceSettings": _ds(profile_areas={0: [1]})}
    found = judge_save("edge", stored, ends, profile)
    assert [(f.rule, f.severity) for f in found] == [("reference_unknown", "refusal")]
    assert judge_save("edge", stored, ends) == ()


def test_an_edge_save_naming_an_area_of_a_profile_with_none_is_refused() -> None:
    stored = {"deviceSettings": _edge(routed={"enabled": False, "area": [0]})}
    ends = {"deviceSettings": _edge(routed={"enabled": True, "area": [5]})}
    profile = {"deviceSettings": _ds(profile_areas={0: []})}
    found = judge_save("edge", stored, ends, profile)
    assert [(f.rule, f.severity) for f in found] == [("reference_unknown", "refusal")]
    assert judge_save("edge", stored, ends) == ()


def test_two_areas_are_too_many_and_none_too_few_while_on() -> None:
    two = _ds(profile_areas={0: [1, 2]}, routed={"enabled": True, "area": [1, 2]})
    none = _ds(profile_areas={0: [1]}, routed={"enabled": True, "area": []})
    assert _profile_rules(two) == ["too_many_items"]
    assert _profile_rules(none) == ["too_few_items"]


def test_too_many_is_the_count_a_list_exceeds() -> None:
    area = schema_of(RoutedInterfaceOspf).field("area")
    assert too_many(area, [1, 2]) == 1
    assert too_many(area, [1]) is None
    assert too_many(DS.field("routed_interfaces"), [1, 2]) is None


def test_dns_on_a_non_global_segment_is_refused() -> None:
    dns = {**DNS_STUBS, "sourceInterface": "GE3"}
    raw: dict[str, Any] = {"segments": [_segment(0, dns=dns), _segment(1, dns=dns)]}
    found = violations(DS, raw, PROFILE, stored=ABSENT)
    assert _rules(found) == ["global_segment_only"]
    assert found[0].path.steps[-1] == FieldStep("dns")


def test_the_default_form_on_a_non_global_segment_passes() -> None:
    sections: dict[str, Any] = {
        "dns": DNS_STUBS,
        "authentication": {"ref": "deviceSettings:authentication"},
        "multicast": STORED_MULTICAST,
    }
    raw: dict[str, Any] = {
        "segments": [_segment(0, **sections), _segment(1, **sections)]
    }
    assert violations(DS, raw, PROFILE, stored=ABSENT) == ()


def _multicast_world() -> dict[str, Any]:
    segment = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}
    return {"segments": [{"segment": segment, "multicast": STORED_MULTICAST}]}


def test_the_stored_multicast_timers_are_accepted_and_round_trip() -> None:
    stored = _multicast_world()
    ctx = Context(PROFILE)
    reading = read_document(DS, copy.deepcopy(stored), stored, ctx=ctx)
    assert reading.value == stored
    assert plan_edits(DS, stored, reading, PROFILE) == ()


def test_a_stated_multicast_timer_plans_that_edit() -> None:
    stored = _multicast_world()
    document = copy.deepcopy(stored)
    document["segments"][0]["multicast"]["pimKeepAliveTimerSeconds"] = 300
    reading = read_document(DS, document, stored, ctx=Context(PROFILE))
    (edit,) = plan_edits(DS, stored, reading, PROFILE)
    assert isinstance(edit, Set)
    assert (edit.before, edit.after) == (None, 300)


def test_multicast_on_off_the_global_segment_is_refused() -> None:
    group = {"rpAddress": "10.0.0.1", "multicastGroups": ["239.1.1.1"]}
    rp = {"staticGroups": [group], "type": "STATIC"}
    multicast = {**STORED_MULTICAST, "enabled": True, "rp": rp}
    raw: dict[str, Any] = {"segments": [_segment(1, multicast=multicast)]}
    assert _profile_rules(raw) == ["global_segment_only"]


SERVICE: Final = "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b"


def test_a_dns_provider_service_off_the_global_segment_is_refused() -> None:
    primary = {**DNS_STUBS["primaryProvider"], "service": SERVICE}
    dns = {**DNS_STUBS, "primaryProvider": primary}
    raw: dict[str, Any] = {"segments": [_segment(0, dns=dns), _segment(1, dns=dns)]}
    assert _profile_rules(raw) == ["global_segment_only"]


def test_an_authentication_service_off_the_global_segment_is_refused() -> None:
    authentication = {"ref": "deviceSettings:authentication", "service": SERVICE}
    raw: dict[str, Any] = {"segments": [_segment(1, authentication=authentication)]}
    assert _profile_rules(raw) == ["global_segment_only"]


def test_the_stored_default_form_on_segment_one_passes() -> None:
    sections: dict[str, Any] = {
        "dns": {
            **DNS_STUBS,
            "primaryProvider": {**DNS_STUBS["primaryProvider"], "service": None},
        },
        "authentication": {"ref": "deviceSettings:authentication", "service": ""},
        "multicast": STORED_MULTICAST,
    }
    raw: dict[str, Any] = {"segments": [_segment(1, **sections)]}
    assert violations(DS, raw, PROFILE, stored=ABSENT) == ()


def test_an_edge_hub_interconnect_enabled_is_wrong_layer() -> None:
    raw = _edge_module(_segment(0, "edge", hubInterconnect={"enabled": True}))
    assert _rules(violations(DS, raw, EDGE, stored=ABSENT)) == ["wrong_layer"]


def _bgp(**bgp: Any) -> dict[str, Any]:
    return _edge_module(_segment(0, "edge", bgp={"enabled": True, **bgp}))


def test_hold_time_under_three_keepalives_breaks_the_relation() -> None:
    found = violations(DS, _bgp(holdtime="100", keepalive="60"), EDGE, stored=ABSENT)
    assert _rules(found) == ["relation_broken"]
    assert found[0].data == {
        "rule": "at_least_times",
        "fields": ["holdtime", "keepalive"],
    }
    valid = _bgp(holdtime="180", keepalive="60")
    assert violations(DS, valid, EDGE, stored=ABSENT) == ()


def test_a_neighbour_hold_time_under_its_keepalive_breaks_the_relation() -> None:
    neighbour = {"neighborIp": "10.0.0.1", "holdtime": "30", "keepalive": "60"}
    raw = _bgp(neighbors=[neighbour])
    assert _rules(violations(DS, raw, EDGE, stored=ABSENT)) == ["relation_broken"]
    neighbour["holdtime"] = "60"
    valid = _bgp(neighbors=[neighbour])
    assert violations(DS, valid, EDGE, stored=ABSENT) == ()


def _loopbacks(*held: tuple[str, int]) -> dict[str, Any]:
    raw = _edge_module(_segment(0, "edge"), _segment(1, "edge"))
    raw["loopbackInterfaces"] = {
        f"LO{n}": {"cidrIp": ip, "segmentId": segment}
        for n, (ip, segment) in enumerate(held, start=1)
    }
    return raw


def test_two_loopbacks_with_one_address_in_a_segment_are_not_unique() -> None:
    raw = _loopbacks(("10.0.0.1", 0), ("10.0.0.1", 0))
    found = violations(DS, raw, EDGE, stored=ABSENT)
    assert _rules(found) == ["not_unique"]
    assert found[0].data == {"value": "10.0.0.1"}


def test_one_address_in_two_segments_is_unique() -> None:
    raw = _loopbacks(("10.0.0.1", 0), ("10.0.0.1", 1))
    assert violations(DS, raw, EDGE, stored=ABSENT) == ()


class _Switch(VcoModel):
    enabled: bool = False
    kind: str = "A"
    name: Annotated[str | MISSING, UsedOnlyWhen("enabled", (True,), required=True)] = (
        MISSING
    )
    note: Annotated[
        str | MISSING, UsedOnlyWhen("kind", unless=("A",), required=True)
    ] = MISSING


SWITCH: Final = schema_of(_Switch)
ANY: Final = Scope(layer="profile")


def test_a_required_field_missing_while_active_is_reported() -> None:
    assert _rules(violations(SWITCH, {"enabled": True}, ANY, stored=ABSENT)) == [
        "active_field_missing"
    ]
    assert violations(SWITCH, {"enabled": False}, ANY, stored=ABSENT) == ()
    assert violations(SWITCH, {"enabled": True, "name": "x"}, ANY, stored=ABSENT) == ()


def test_unless_makes_a_field_active_for_every_other_value() -> None:
    assert _rules(violations(SWITCH, {"kind": "B"}, ANY, stored=ABSENT)) == [
        "active_field_missing"
    ]
    assert violations(SWITCH, {"kind": "A"}, ANY, stored=ABSENT) == ()


class _Pair(VcoModel):
    low: Annotated[int, Related("at_most", ("low", "high"))] = 0
    high: int = 0
    left: Annotated[str, Related("differ", ("left", "right"), none=("",))] = ""
    right: str = ""
    pick: Annotated[str, Related("member_of", ("pick", "choices"), none=("",))] = ""
    choices: list[str] = Field(default_factory=list)


PAIR: Final = schema_of(_Pair)


@pytest.mark.parametrize(
    ("data", "broken"),
    [
        ({"low": 3, "high": 2}, ["at_most"]),
        ({"low": 2, "high": 2}, []),
        ({"left": "a", "right": "a"}, ["differ"]),
        ({"left": "", "right": ""}, []),
        ({"pick": "x", "choices": ["y"]}, ["member_of"]),
        ({"pick": "y", "choices": ["y"]}, []),
    ],
)
def test_each_relation(data: Json, broken: list[str]) -> None:
    found = violations(PAIR, data, ANY, stored=ABSENT)
    assert [v.data["rule"] for v in found] == broken


def test_ospf_on_an_edge_is_wrong_layer() -> None:
    raw = _edge_module(_segment(0, "edge", ospf=_areas([1])))
    found = violations(DS, raw, EDGE, stored=ABSENT)
    assert _rules(found) == ["wrong_layer"]
    profile = _ds(profile_areas={0: [1]})
    assert violations(DS, profile, PROFILE, stored=ABSENT) == ()


def test_a_field_is_misplaced_only_on_the_other_layer() -> None:
    loopbacks = DS.field("loopback_interfaces")
    assert misplaced(loopbacks, "profile")
    assert not misplaced(loopbacks, "edge")
    assert misplaced(DS.field("models"), "edge")
    assert not misplaced(DS.field("segments"), "edge")


def test_an_edge_with_no_segments_key_and_one_with_none_has_no_violation() -> None:
    loopback = {"cidrIp": "10.0.0.1", "segmentId": 0}
    routed = {"name": "GE3", "segmentId": 0, "ospf": {"enabled": True, "area": [0]}}
    absent: dict[str, Any] = {
        "loopbackInterfaces": {"LO1": loopback},
        "routedInterfaces": [routed],
    }
    empty = {**absent, "segments": []}
    assert violations(DS, absent, EDGE, stored=ABSENT) == ()
    assert violations(DS, empty, EDGE, stored=ABSENT) == ()


def test_a_stored_break_is_a_warning_and_a_new_one_a_refusal() -> None:
    dns = {**DNS_STUBS, "sourceInterface": "GE3"}
    stored: dict[str, Any] = {"segments": [_segment(0), _segment(1, dns=dns)]}
    after: dict[str, Any] = {
        **stored,
        "segments": [*stored["segments"], _segment(2, dns=dns)],
    }
    found = judge(
        UNIT,
        before=violations(DS, stored, PROFILE, stored=stored),
        after=violations(DS, after, PROFILE, stored=stored),
    )
    assert [(f.rule, f.severity) for f in found] == [
        ("global_segment_only", "warning"),
        ("global_segment_only", "refusal"),
    ]


def test_a_wrong_layer_value_in_its_default_form_passes() -> None:
    plain: dict[str, Any] = {"lan": {"managementTraffic": {}}}
    assert violations(DS, plain, PROFILE, stored=ABSENT) == ()
    changed: dict[str, Any] = {"lan": {"managementTraffic": {"sourceInterface": "GE3"}}}
    assert _rules(violations(DS, changed, PROFILE, stored=ABSENT)) == ["wrong_layer"]


def test_a_wrong_layer_value_is_plain_against_the_default_of_the_layer_holding_it() -> (
    None
):
    edge_ha: dict[str, Any] = {
        "enabled": False,
        "interface": "GE1",
        "vmacoverride": False,
        "wanmacoverride": False,
        "haGracefulSwitchover": False,
        "haFailoverCount": 7.0,
        "preEmptSwitchover": False,
    }
    assert violations(DS, {"ha": {}}, PROFILE, stored=ABSENT) == ()
    assert violations(DS, {"ha": edge_ha}, EDGE, stored=ABSENT) == ()
    assert violations(DS, {"ha": edge_ha}, PROFILE, stored=ABSENT) == ()
    changed: dict[str, Any] = {"ha": {**edge_ha, "enabled": True}}
    assert _rules(violations(DS, changed, PROFILE, stored=ABSENT)) == ["wrong_layer"]


def test_a_document_changing_a_profiles_default_form_is_refused() -> None:
    stored: dict[str, Any] = {"lan": {"managementTraffic": {}}, "segments": []}
    document: dict[str, Any] = {
        "lan": {"management_traffic": {"source_interface": "GE3"}}
    }
    with pytest.raises(DocumentError) as raised:
        _ = read_document(DS, document, stored, ctx=Context(PROFILE))
    assert raised.value.rule == "layer"


def _direct(*providers: str, enabled: bool = True) -> dict[str, Any]:
    return {
        "enabled": enabled,
        "providers": [{"logicalId": p, "config": {"enabled": True}} for p in providers],
    }


def _direct_rules(
    stored: dict[str, Any], ends: dict[str, Any], kind: str = "profile"
) -> list[tuple[str, str]]:
    found = judge_save(kind, {"deviceSettings": stored}, {"deviceSettings": ends})  # pyright: ignore[reportArgumentType]
    return [(f.rule, f.severity) for f in found if f.rule.startswith("edge_direct")]


def _with_direct(direct: dict[str, Any]) -> dict[str, Any]:
    return {"segments": [_segment(0, edgeDirect=direct)]}


def test_a_profile_turning_nsd_off_with_providers_listed_is_refused() -> None:
    stored = _with_direct(_direct("a"))
    ends = _with_direct(_direct("a", enabled=False))
    assert _direct_rules(stored, ends) == [
        ("edge_direct_off_with_providers", "refusal")
    ]


def test_a_profile_turning_nsd_off_with_providers_emptied_is_allowed() -> None:
    stored = _with_direct(_direct("a"))
    ends = _with_direct(_direct(enabled=False))
    assert _direct_rules(stored, ends) == [("edge_direct_provider_removed", "warning")]


def test_a_stored_off_with_providers_section_the_save_leaves_alone_is_a_warning() -> (
    None
):
    stored = _with_direct(_direct("a", enabled=False))
    assert _direct_rules(stored, stored) == [
        ("edge_direct_off_with_providers", "warning")
    ]


def test_an_edge_is_never_refused_or_warned_for_nsd_via_edge() -> None:
    stored = _with_direct(_direct("a"))
    ends = _with_direct(_direct("a", enabled=False))
    assert _direct_rules(stored, ends, "edge") == []
    assert _direct_rules(stored, _with_direct(_direct()), "edge") == []


def test_removing_one_nsd_from_an_enabled_profile_warns_with_its_id() -> None:
    stored = _with_direct(_direct("a", "b"))
    found = judge_save(
        "profile",
        {"deviceSettings": stored},
        {"deviceSettings": _with_direct(_direct("a"))},
    )
    warned = [f for f in found if f.rule == "edge_direct_provider_removed"]
    assert [(f.severity, dict(f.data)) for f in warned] == [
        ("warning", {"provider": "b", "segment": "S0"})
    ]


def test_adding_or_keeping_nsds_warns_of_nothing() -> None:
    stored = _with_direct(_direct("a"))
    assert _direct_rules(stored, stored) == []
    assert _direct_rules(stored, _with_direct(_direct("a", "b"))) == []
    assert (
        _direct_rules(
            _with_direct(_direct("a", enabled=False)), _with_direct(_direct())
        )
        == []
    )


def _allow_list(*held: str) -> Json:
    return {"services": {"ssh": {"enabled": True, "allowSelectedIp": list(held)}}}


def test_an_allow_list_naming_one_address_twice_is_not_unique() -> None:
    raw = _allow_list("10.0.0.1", "10.0.0.2", "10.0.0.1")
    found = violations(FW, raw, FW_EDGE, stored=ABSENT)
    assert _rules(found) == ["not_unique"]
    assert found[0].data == {"value": "10.0.0.1"}


def test_an_allow_list_with_blank_placeholders_and_distinct_addresses_is_unique() -> (
    None
):
    raw = _allow_list("10.0.0.1", "", "", "10.0.0.2")
    assert violations(FW, raw, FW_EDGE, stored=ABSENT) == ()


def test_an_ipv6_allow_list_naming_one_address_twice_is_not_unique() -> None:
    raw: Json = {
        "services": {"snmp": {"enabled": True, "allowSelectedIpV6": ["b", "b"]}}
    }
    found = violations(FW, raw, FW_EDGE, stored=ABSENT)
    assert _rules(found) == ["not_unique"]


def test_a_save_stating_an_allow_list_address_twice_is_refused_before_sending() -> None:
    stored: Json = {"services": {"ssh": {"enabled": True, "allowSelectedIp": ["a"]}}}
    ends = _allow_list("a", "b", "a")
    found = judge_save("edge", {"firewall": stored}, {"firewall": ends})
    assert [(f.rule) for f in refusals(found)] == ["not_unique"]


def test_a_profile_lag_row_may_hold_an_empty_member_list() -> None:
    row = ui_bases.ui_routed("LAG1")
    stored: dict[str, Any] = {"routedInterfaces": [row]}
    document: Json = {
        "routedInterfaces": {"LAG1": {"_op": "replace", **copy.deepcopy(row)}}
    }
    reading = read_document(DS, document, stored, ctx=Context(PROFILE))
    assert plan_edits(DS, stored, reading, PROFILE) == ()


def test_a_profile_lag_row_with_members_is_refused() -> None:
    row = ui_bases.ui_routed("LAG1")
    stored: dict[str, Any] = {"routedInterfaces": [row]}
    members: Json = [{"name": "GE3"}]
    document: Json = {
        "routedInterfaces": {
            "LAG1": {"_op": "replace", **copy.deepcopy(row), "slaveInterfaces": members}
        }
    }
    with pytest.raises(DocumentError) as raised:
        read_document(DS, document, stored, ctx=Context(PROFILE))
    assert raised.value.rule == "layer"
