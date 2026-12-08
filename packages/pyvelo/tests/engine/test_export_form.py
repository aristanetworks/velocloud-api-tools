from typing import cast

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.client.models.configuration.qos.segment import CosMapping
from pyvelo.core.identity import ApplicationIdentity, HubIdentity, SegmentIdentity
from pyvelo.engine.document import Context, plan_edits, read_document
from pyvelo.engine.export import named
from pyvelo.engine.fallbacks import fallback
from pyvelo.engine.json import Json, is_dict
from pyvelo.engine.names import NameLookup
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import schema_of

from .document_support import (
    COS_MAPPING,
    PROFILE_QOS,
    QOS,
    built_rule,
    qos,
    rules_of,
    stored,
    with_segment,
)
from .test_names import GLOBAL, StubLookup, StubTable
from .test_target_lists import rule

SKYPE = ApplicationIdentity("Skype", 767)
LOADED = {
    SegmentIdentity: StubTable(),
    HubIdentity: StubTable(),
    ApplicationIdentity: StubTable(),
}
NAMES = StubLookup(GLOBAL, SKYPE, tables=LOADED)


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


def test_a_local_edge_zscaler_config_at_its_default_is_exported_and_kept() -> None:
    root = schema_of(DeviceSettingsData)
    scope = Scope(layer="edge", module="deviceSettings")
    held = fallback(root, root.field("zscaler"), scope)
    assert held.kind == "value"
    value: Json = {"zscaler": held.value}
    document = named(root, value, scope)
    assert is_dict(document)
    assert "zscaler" in document
    profile: Json = {"zscaler": {"config": {"enabled": True, "override": False}}}
    reading = read_document(root, document, value, ctx=Context(scope, profile=profile))
    assert plan_edits(root, value, reading, scope) == ()


def test_a_field_stored_on_the_wrong_layer_is_left_out_and_kept() -> None:
    edge = Scope(layer="edge", module="QOS")
    value = with_segment(qos(), defaults=[])
    document = named(QOS, value, edge)
    assert "defaults" not in _segment_of(document)
    reading = read_document(QOS, document, value, ctx=Context(edge))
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
