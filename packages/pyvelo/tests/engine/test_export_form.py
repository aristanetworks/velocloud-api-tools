from collections.abc import Callable
from typing import cast

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.client.models.configuration.qos.segment import CosMapping
from pyvelo.core.identity import ApplicationIdentity, HubIdentity, SegmentIdentity
from pyvelo.engine.document import Context, plan_edits, read_document, target
from pyvelo.engine.export import named
from pyvelo.engine.fallbacks import fallback
from pyvelo.engine.json import Json, is_dict
from pyvelo.engine.names import NameLookup
from pyvelo.engine.places import Scope
from pyvelo.engine.repairs import repair_document, stored_repairs
from pyvelo.engine.schema import schema_of

from .backhaul_support import NSD_NAMES, VE
from .document_support import (
    COS_MAPPING,
    PROFILE_QOS,
    QOS,
    built_rule,
    profile_for,
    qos,
    rules_of,
    stored,
    with_segment,
)
from .test_backhaul import HUBS, at, read_rule
from .test_destination import to
from .test_names import GLOBAL, StubLookup, StubTable
from .test_nsd import SCOPES, ctx_of, stored_nsd
from .test_target_lists import rule

SKYPE = ApplicationIdentity("Skype", 767)
LOADED = {
    SegmentIdentity: StubTable(),
    HubIdentity: StubTable(),
    ApplicationIdentity: StubTable(),
}
NAMES = StubLookup(GLOBAL, SKYPE, tables=LOADED)
ROUTE_ACTIONS = (
    "edge_to_edge_route_action",
    "edge_to_data_center_route_action",
    "edge_to_cloud_route_action",
)


def _application(names: NameLookup | None, appid: int) -> Json:
    held = built_rule(rule("voice"))
    match = held["match"]
    assert is_dict(match)
    match["appid"] = appid
    (shown,) = rules_of(named(QOS, qos(held), PROFILE_QOS, names=names))
    assert is_dict(shown)
    match = shown["match"]
    assert is_dict(match)
    return match["application_id"]


def _segment_of(value: Json) -> dict[str, Json]:
    assert is_dict(value)
    segments = value["segments"]
    assert isinstance(segments, list)
    segment = segments[0]
    assert is_dict(segment)
    return segment


def test_an_export_starts_with_the_complete_marker() -> None:
    exported = named(QOS, qos(), PROFILE_QOS)
    assert next(iter(cast("dict[str, Json]", exported))) == "_form"


def test_an_empty_module_exports_as_the_marker_alone() -> None:
    assert named(QOS, {}, PROFILE_QOS) == {"_form": "complete"}


def test_a_rule_at_its_template_exports_its_name_and_its_choices() -> None:
    (shown,) = rules_of(named(QOS, qos(built_rule(rule("voice"))), PROFILE_QOS))
    assert shown == {
        "name": "voice",
        "match": {"destination": "any"},
        "priority": "low",
        "service_class": "transactional",
    }


def test_a_match_field_off_its_sentinel_is_the_only_match_field_exported() -> None:
    held = built_rule(rule("voice"))
    match = held["match"]
    assert is_dict(match)
    match["dscp"] = 46
    (shown,) = rules_of(named(QOS, qos(held), PROFILE_QOS))
    assert is_dict(shown)
    assert shown["match"] == {"dscp": 46, "destination": "any"}


def test_choice_keys_replace_the_route_actions_they_set() -> None:
    held = stored(
        PROFILE_QOS, network_service="direct", priority="high", service_class="bulk"
    )
    (shown,) = rules_of(named(QOS, qos(held), PROFILE_QOS))
    assert is_dict(shown)
    assert {"network_service", "priority", "service_class"} <= shown.keys()
    action = shown.get("action", {})
    assert is_dict(action)
    assert "edge_to_cloud_route_action" not in action


def test_a_field_with_no_fallback_is_always_exported() -> None:
    value = with_segment(qos(built_rule(rule("a"))), cosMapping=COS_MAPPING)
    segment = _segment_of(named(QOS, value, PROFILE_QOS))
    mapping = segment["cos_mapping"]
    assert is_dict(mapping)
    transactional = mapping["transactional"]
    assert is_dict(transactional)
    assert transactional["high"] == {"value": 21}
    assert transactional["normal"] == {"value": 7}


def test_a_section_at_its_default_is_left_out_and_reads_back_as_its_default() -> None:
    default = CosMapping().model_dump(mode="json", by_alias=True)
    value = with_segment(qos(built_rule(rule("a"))), cosMapping=default)
    document = named(QOS, value, PROFILE_QOS)
    assert "cos_mapping" not in _segment_of(document)
    reading = read_document(QOS, document, value, ctx=Context(PROFILE_QOS))
    assert plan_edits(QOS, value, reading, PROFILE_QOS) == ()


@pytest.mark.parametrize("flag", [False, True])
def test_a_profile_export_never_states_the_cos_mapping_flag(
    flag: bool,  # noqa: FBT001 (a parametrized flag)
) -> None:
    default = CosMapping().model_dump(mode="json", by_alias=True)
    value = with_segment(
        qos(built_rule(rule("a"))), cosMapping={**default, "override": flag}
    )
    document = named(QOS, value, PROFILE_QOS)
    exported = _segment_of(document).get("cos_mapping", {})
    assert is_dict(exported)
    assert "override" not in exported
    reading = read_document(QOS, document, value, ctx=Context(PROFILE_QOS))
    assert plan_edits(QOS, value, reading, PROFILE_QOS) == ()


def test_a_local_edge_zscaler_config_at_its_default_is_exported_and_kept() -> None:
    root = schema_of(DeviceSettingsData)
    scope = Scope(layer="edge", module="deviceSettings")
    held = fallback(root, root.field("zscaler"), scope)
    assert held.kind == "value"
    value: Json = {"zscaler": held.value}
    document = named(root, value, scope, profile=profile_for(scope))
    assert is_dict(document)
    assert "zscaler" in document
    profile: Json = {"zscaler": {"config": {"enabled": True, "override": False}}}
    reading = read_document(root, document, value, ctx=Context(scope, profile=profile))
    assert plan_edits(root, value, reading, scope) == ()


PROFILE_DS = Scope(layer="profile", module="deviceSettings")


def test_an_optional_object_at_its_baseline_is_exported_as_empty() -> None:
    root = schema_of(DeviceSettingsData)
    edge = Scope("edge", "deviceSettings")
    value: Json = {"autoSimSwitchover": {}}
    ctx = Context(edge, profile=profile_for(edge))
    document = named(root, value, edge, profile=ctx.profile)
    assert document == {"_form": "complete", "auto_sim_switchover": {}}
    elsewhere = target(root, document, {}, ctx=ctx)
    assert elsewhere == value


def test_an_object_of_a_field_holding_an_object_or_a_list_is_exported_when_empty() -> (
    None
):
    root = schema_of(DeviceSettingsData)
    providers: Json = {"primaryProvider": {}, "backupProvider": {}}
    segment: Json = {
        "segment": {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"},
        "dns": {**providers, "privateProviders": {}},
    }
    names = StubLookup(GLOBAL)
    document = named(root, {"segments": [segment]}, PROFILE_DS, names=names)
    assert is_dict(document)
    (shown,) = cast("list[Json]", document["segments"])
    assert is_dict(shown)
    assert shown["dns"] == {
        "primary_provider": {},
        "backup_provider": {},
        "private_providers": {},
    }
    ctx = Context(PROFILE_DS, names=names)
    elsewhere = target(root, document, {"segments": []}, ctx=ctx)
    assert is_dict(elsewhere)
    (built,) = cast("list[Json]", elsewhere["segments"])
    assert is_dict(built)
    dns = built["dns"]
    assert is_dict(dns)
    assert dns["privateProviders"] == {}


def test_a_field_stored_on_the_wrong_layer_is_left_out_and_kept() -> None:
    edge = Scope(layer="edge", module="QOS")
    value = with_segment(qos(), defaults=[])
    ctx = Context(edge, profile=profile_for(edge))
    document = named(QOS, value, edge, profile=ctx.profile)
    assert "defaults" not in _segment_of(document)
    reading = read_document(QOS, document, value, ctx=ctx)
    assert plan_edits(QOS, value, reading, edge) == ()


def test_an_application_id_with_a_name_is_exported_as_the_name() -> None:
    assert _application(NAMES, 767) == "Skype"


def test_an_export_without_names_writes_the_id() -> None:
    assert _application(None, 767) == 767


@pytest.mark.parametrize(
    ("names", "appid"),
    [
        (NAMES, 999),
        (StubLookup(GLOBAL, SKYPE, tables={SegmentIdentity: StubTable()}), 767),
        (
            StubLookup(GLOBAL, SKYPE, ApplicationIdentity("Skype", 768), tables=LOADED),
            768,
        ),
    ],
    ids=["unknown", "table-unloaded", "name-shared"],
)
def test_an_id_whose_name_does_not_round_trip_is_exported_as_the_id(
    names: NameLookup, appid: int
) -> None:
    assert _application(names, appid) == appid


def test_an_exported_application_name_reads_back_to_its_id() -> None:
    held = built_rule(rule("voice"))
    match = held["match"]
    assert is_dict(match)
    match["appid"] = 767
    value = qos(held)
    exported = named(QOS, value, PROFILE_QOS, names=NAMES)
    reading = read_document(QOS, exported, value, ctx=Context(PROFILE_QOS, names=NAMES))
    assert plan_edits(QOS, value, reading, PROFILE_QOS) == ()


TYPICAL_ROUTES: dict[str, Callable[[Scope], dict[str, Json]]] = {
    "edge2Any": lambda s: read_rule(s, None, to("any", network_service="multipath")),
    "edge2Cloud": lambda s: read_rule(s, None, to("internet", network_service=HUBS)),
    "edge2Edge": lambda s: read_rule(s, None, to("edge", network_service="multipath")),
    "edge2DataCenter": lambda s: stored_nsd(s, VE),
}
USED_ROUTES = {
    "edge2Any": set(ROUTE_ACTIONS),
    "edge2Cloud": {"edge_to_cloud_route_action"},
    "edge2Edge": {"edge_to_edge_route_action"},
    "edge2DataCenter": {"edge_to_data_center_route_action"},
}
STALE_ROUTES: dict[str, dict[str, str]] = {
    "edge2Cloud": {
        "edge2EdgeRouteAction": "gateway",
        "edge2DataCenterRouteAction": "gateway",
    },
    "edge2Edge": {
        "edge2DataCenterRouteAction": "gateway",
        "edge2CloudRouteAction": "direct",
    },
    "edge2DataCenter": {
        "edge2EdgeRouteAction": "gateway",
        "edge2CloudRouteAction": "direct",
    },
}


DOCUMENT_ROUTES: dict[str, str] = {
    "edge2EdgeRouteAction": ROUTE_ACTIONS[0],
    "edge2DataCenterRouteAction": ROUTE_ACTIONS[1],
    "edge2CloudRouteAction": ROUTE_ACTIONS[2],
}


def stating_used_routes(rule: dict[str, Json], route_type: str) -> dict[str, Json]:
    for route, shown in DOCUMENT_ROUTES.items():
        if shown in USED_ROUTES[route_type]:
            action = at(rule, f"action.{route}")
            assert is_dict(action)
            action["serviceGroup"] = "PUBLIC_WIRED"
    return rule


def with_stale_routes(scope: Scope, route_type: str) -> dict[str, Json]:
    rule = TYPICAL_ROUTES[route_type](scope)
    for route, policy in STALE_ROUTES[route_type].items():
        action = at(rule, f"action.{route}")
        assert is_dict(action)
        action["routePolicy"] = policy
    return rule


def _route_actions(scope: Scope, rule: dict[str, Json]) -> set[str]:
    data = qos(rule)
    ctx = ctx_of(scope)
    exported = named(QOS, data, scope, names=ctx.names, profile=profile_for(scope))
    reading = read_document(QOS, exported, data, ctx=ctx)
    assert plan_edits(QOS, data, reading, scope) == ()
    (shown,) = rules_of(exported)
    action = at(shown, "action")
    return set(action) & set(ROUTE_ACTIONS) if is_dict(action) else set()


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("route_type", TYPICAL_ROUTES)
def test_a_typical_rule_exports_no_route_action_it_does_not_use(
    scope: Scope, route_type: str
) -> None:
    rule = stating_used_routes(TYPICAL_ROUTES[route_type](scope), route_type)
    assert at(rule, "action.routeType") == route_type
    assert _route_actions(scope, rule) == USED_ROUTES[route_type]


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("route_type", STALE_ROUTES)
def test_stale_unused_route_actions_are_exported_until_repaired(
    scope: Scope, route_type: str
) -> None:
    rule = stating_used_routes(with_stale_routes(scope, route_type), route_type)
    stale = {DOCUMENT_ROUTES[route] for route in STALE_ROUTES[route_type]}
    assert _route_actions(scope, rule) == stale | USED_ROUTES[route_type]
    held = qos(rule)
    fix = repair_document(QOS, stored_repairs(QOS, held, scope, NSD_NAMES))
    assert fix != {}
    repaired = target(QOS, fix, held, ctx=ctx_of(scope))
    (after,) = rules_of(repaired)
    assert is_dict(after)
    assert _route_actions(scope, after) == USED_ROUTES[route_type]
