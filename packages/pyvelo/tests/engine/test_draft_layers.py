import uuid
from dataclasses import replace
from typing import Any, cast

import pytest
from pyvelo.client.models.configuration import (
    DeviceSettingsData,
    FirewallData,
    QosData,
)
from pyvelo.client.models.configuration.qos import QosSegment
from pyvelo.client.models.configuration.qos.qoe import QoeSettings
from pyvelo.core.identity import SegmentIdentity
from pyvelo.core.layers import Edge, Profile
from pyvelo.engine.diff import Add, Edit, Set, apply, diff
from pyvelo.engine.document import plan_edits, read_document
from pyvelo.engine.draft import Draft, DraftClosed, UnitKey, edit_one
from pyvelo.engine.json import ABSENT, Json, copy_json, is_dict
from pyvelo.engine.normalize import default_of
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.records import Context, DocumentError
from pyvelo.engine.schema import BaseModel, List, Object, schema_of
from pyvelo.engine.segments import template_entry
from pyvelo.engine.views import (
    Write,
    effective_of,
    field_at,
    items,
    node_at,
    segment_entry,
    value_of,
    view,
)

from .backhaul_support import GLOBAL as NAMES_GLOBAL
from .backhaul_support import Names, context

GLOBAL: Json = {"segmentId": 0, "name": "Global Segment"}
GUEST: Json = {"segmentId": 1, "name": "Guest"}
EDGE_FW = UnitKey("firewall", "edge")
EDGE_QOS = UnitKey("QOS", "edge")
SYSLOG = Path((FieldStep("syslog_forwarding"),))
ATP = Path((FieldStep("atp_enabled"),))
SECURITY = Path((FieldStep("securityFeatures"),))


def firewall(*segments: Json, **top: Json) -> Json:
    held = segments or ({"segment": GLOBAL, "outbound": []},)
    return {**top, "segments": list(held)}


def fw_edge(raw: Json, profile: Json) -> Any:
    return edit_one(FirewallData[Edge], raw, layer="edge", profile=profile)


def cos_mapping(high: int) -> Json:
    segments = cast("List", schema_of(QosData[Edge]).field("segments").node)
    cos = cast("Object", segments.item).field("cos_mapping")
    found = cast("dict[str, Any]", copy_json(default_of(cos, Scope("profile", "QOS"))))
    found["bulk"]["high"]["value"] = high
    return found


def by_path(edits: tuple[Edit, ...]) -> dict[Path, Edit]:
    return {e.path: e for e in edits}


def reads_back(
    d: Draft, key: UnitKey, cls: type[BaseModel], raw: Json, profile: Json
) -> None:
    root = schema_of(cls)
    scope = Scope(key.layer, key.module)
    ctx = Context(scope, copy_json(profile))
    reading = read_document(root, d.as_document(key), raw, ctx=ctx)
    assert plan_edits(root, raw, reading, scope) == d.edits().get(key, ())


def c6_holds(d: Draft, key: UnitKey, root: Object, raw: Json, profile: Json) -> None:
    scope = Scope(key.layer, key.module)
    edits = d.edits().get(key, ())
    ctx = Context(scope, ABSENT if profile is None else copy_json(profile))
    reading = read_document(root, d.as_document(key), raw, ctx=ctx)
    working = d.working(key)
    assert not diff(root, working, reading.value, scope)
    applied = apply(root, edits, copy_json(raw), scope)
    assert not diff(root, applied, reading.value, scope)
    assert set(reading.pins) == set(d.pins().get(key, ()))


def test_a_segment_id_changed_beside_two_segments_holding_one_id_is_refused() -> None:
    allow: Json = {"allow_or_deny": "allow"}
    raw: Json = {
        "segments": [
            {"segment": {"segmentId": 2, "name": "b"}},
            {
                "segment": {"segmentId": 0, "name": "1"},
                "outbound": [{"name": "a", "match": {}, "action": allow}],
            },
            {
                "segment": {"name": "a", "segmentId": 2},
                "outbound": [{"name": "a", "match": {}, "action": allow}],
            },
        ]
    }
    with edit_one(FirewallData[Profile], raw, layer="profile") as (fw, d):
        items(fw.segments)["1"].segment.segment_id = 1
    root = schema_of(FirewallData[Profile])
    scope = Scope("profile", "firewall")
    with pytest.raises(DocumentError) as raised:
        _ = read_document(
            root,
            d.as_document(UnitKey("firewall", "profile")),
            raw,
            ctx=Context(scope, ABSENT),
        )
    assert raised.value.rule == "duplicate"


def test_set_local_with_the_profile_value_pins_the_place() -> None:
    raw, profile = firewall(), firewall(syslog_forwarding=True)
    with fw_edge(raw, profile) as (fw, d):
        fw.syslog_forwarding.set_local(True)
        assert fw.syslog_forwarding.is_local
    assert d.edits() == {EDGE_FW: (Set(SYSLOG, ABSENT, after=True),)}
    assert d.pins() == {EDGE_FW: (SYSLOG,)}
    assert d.as_document(EDGE_FW) == {"syslog_forwarding": {"_pin": True}}
    reads_back(d, EDGE_FW, FirewallData[Edge], raw, profile)


def test_set_local_on_a_place_already_local_with_the_value_is_a_pin_alone() -> None:
    raw, profile = firewall(syslog_forwarding=True), firewall(syslog_forwarding=True)
    with fw_edge(raw, profile) as (fw, d):
        fw.syslog_forwarding.set_local(True)
    assert d.edits() == {}
    assert d.pins() == {EDGE_FW: (SYSLOG,)}
    assert d.as_document(EDGE_FW) == {"syslog_forwarding": {"_pin": True}}
    reads_back(d, EDGE_FW, FirewallData[Edge], raw, profile)


def test_set_local_with_another_value_is_a_set_and_a_pin() -> None:
    raw, profile = firewall(), firewall(syslog_forwarding=True)
    with fw_edge(raw, profile) as (fw, d):
        fw.syslog_forwarding.set_local(False)
    assert d.edits() == {EDGE_FW: (Set(SYSLOG, ABSENT, after=False),)}
    assert d.pins() == {EDGE_FW: (SYSLOG,)}
    assert d.as_document(EDGE_FW) == {"syslog_forwarding": {"_pin": False}}
    reads_back(d, EDGE_FW, FirewallData[Edge], raw, profile)


def test_a_plain_value_equal_to_what_the_edge_runs_with_stays_inherited() -> None:
    raw, profile = firewall(), firewall(syslog_forwarding=True)
    with fw_edge(raw, profile) as (fw, d):
        syslog = fw.syslog_forwarding
        fw.syslog_forwarding = True
        assert not syslog.is_local
    assert d.edits() == {}
    assert d.pins() == {}
    assert d.as_document(EDGE_FW) == {}
    reads_back(d, EDGE_FW, FirewallData[Edge], raw, profile)


def test_a_plain_value_unlike_the_profile_makes_the_place_local_without_a_pin() -> None:
    raw, profile = firewall(), firewall(syslog_forwarding=True)
    with fw_edge(raw, profile) as (fw, d):
        fw.syslog_forwarding = False
    assert d.edits() == {EDGE_FW: (Set(SYSLOG, ABSENT, after=False),)}
    assert d.pins() == {}
    assert d.as_document(EDGE_FW) == {"syslog_forwarding": False}
    reads_back(d, EDGE_FW, FirewallData[Edge], raw, profile)


def test_localize_pins_the_value_the_edge_runs_with() -> None:
    raw, profile = firewall(), firewall(syslog_forwarding=True)
    with fw_edge(raw, profile) as (fw, d):
        assert fw.syslog_forwarding.localize() is True
        assert fw.syslog_forwarding.local is True
    assert d.edits() == {EDGE_FW: (Set(SYSLOG, ABSENT, after=True),)}
    assert d.pins() == {EDGE_FW: (SYSLOG,)}
    assert d.as_document(EDGE_FW) == {"syslog_forwarding": {"_pin": True}}
    reads_back(d, EDGE_FW, FirewallData[Edge], raw, profile)


def test_localize_gives_an_object_to_change_in_place() -> None:
    raw, profile = firewall(), firewall()
    services = Path((FieldStep("services"),))
    with fw_edge(raw, profile) as (fw, d):
        held = fw.services.localize()
        held.logging_enabled = True
    found = d.edits()[EDGE_FW]
    assert [e.path for e in found] == [services]
    assert d.pins() == {EDGE_FW: (services,)}
    reads_back(d, EDGE_FW, FirewallData[Edge], raw, profile)


def test_inherit_returns_the_place_to_inheriting_and_drops_its_pin() -> None:
    raw, profile = firewall(syslog_forwarding=False), firewall(syslog_forwarding=True)
    with fw_edge(raw, profile) as (fw, d):
        fw.syslog_forwarding.set_local(True)
        fw.syslog_forwarding.inherit()
        assert not fw.syslog_forwarding.is_local
        assert effective_of(fw.syslog_forwarding) is True
    assert d.edits() == {EDGE_FW: (Set(SYSLOG, before=False, after=ABSENT),)}
    assert d.pins() == {}
    reads_back(d, EDGE_FW, FirewallData[Edge], raw, profile)


def test_a_place_inherited_after_its_pin_and_made_local_again_is_not_pinned() -> None:
    raw, profile = firewall(), firewall(syslog_forwarding=True)
    with fw_edge(raw, profile) as (fw, d):
        fw.syslog_forwarding.set_local(True)
        fw.syslog_forwarding.inherit()
        fw.syslog_forwarding = False
    assert d.edits() == {EDGE_FW: (Set(SYSLOG, ABSENT, after=False),)}
    assert d.pins() == {}
    reads_back(d, EDGE_FW, FirewallData[Edge], raw, profile)


def test_a_none_on_a_local_place_inherits() -> None:
    raw, profile = firewall(syslog_forwarding=False), firewall(syslog_forwarding=True)
    with fw_edge(raw, profile) as (fw, d):
        syslog = fw.syslog_forwarding
        fw.syslog_forwarding = None
        assert not syslog.is_local
    assert d.edits() == {EDGE_FW: (Set(SYSLOG, before=False, after=ABSENT),)}
    reads_back(d, EDGE_FW, FirewallData[Edge], raw, profile)


def test_a_none_on_an_inheriting_place_is_no_edit() -> None:
    raw, profile = firewall(), firewall(syslog_forwarding=True)
    with fw_edge(raw, profile) as (fw, d):
        fw.syslog_forwarding = None
    assert d.edits() == {}
    reads_back(d, EDGE_FW, FirewallData[Edge], raw, profile)


def test_a_group_member_set_local_makes_the_group_local() -> None:
    raw, profile = firewall(), firewall(atp_enabled=True)
    security = default_of(
        schema_of(FirewallData[Edge]).field("security_features"),
        Scope("profile", "firewall"),
    )
    with fw_edge(raw, profile) as (fw, d):
        fw.atp_enabled.set_local(False)
        assert fw.security_features.is_local
    assert by_path(d.edits()[EDGE_FW]) == {
        ATP: Set(ATP, ABSENT, after=False),
        SECURITY: Set(SECURITY, ABSENT, after=security),
    }
    assert set(d.pins()[EDGE_FW]) == {ATP, SECURITY}
    reads_back(d, EDGE_FW, FirewallData[Edge], raw, profile)


def test_a_group_member_whose_profile_holds_null_copies_the_profile_default() -> None:
    raw = firewall()
    profile = firewall(atp_enabled=True, securityFeatures=None)
    security = default_of(
        schema_of(FirewallData[Edge]).field("security_features"),
        Scope("profile", "firewall"),
    )
    with fw_edge(raw, profile) as (fw, d):
        fw.atp_enabled.set_local(False)
    assert by_path(d.edits()[EDGE_FW]) == {
        ATP: Set(ATP, ABSENT, after=False),
        SECURITY: Set(SECURITY, ABSENT, after=security),
    }
    reads_back(d, EDGE_FW, FirewallData[Edge], raw, profile)


def test_a_group_member_given_a_plain_value_makes_the_group_local_unpinned() -> None:
    raw, profile = firewall(), firewall(atp_enabled=False)
    with fw_edge(raw, profile) as (fw, d):
        fw.atp_enabled = True
        assert fw.security_features.is_local
    assert {e.path for e in d.edits()[EDGE_FW]} == {ATP, SECURITY}
    assert d.pins() == {}
    reads_back(d, EDGE_FW, FirewallData[Edge], raw, profile)


def test_a_group_member_inherit_inherits_the_group() -> None:
    security: Json = {"idpsEnabled": True}
    raw = firewall(atp_enabled=True, securityFeatures=security)
    profile = firewall(atp_enabled=False)
    with fw_edge(raw, profile) as (fw, d):
        fw.security_features.inherit()
        assert not fw.atp_enabled.is_local
    assert by_path(d.edits()[EDGE_FW]) == {
        ATP: Set(ATP, before=True, after=ABSENT),
        SECURITY: Set(SECURITY, security, after=ABSENT),
    }
    reads_back(d, EDGE_FW, FirewallData[Edge], raw, profile)


EDGE_SEGMENT_CASES: tuple[tuple[str, type[BaseModel]], ...] = (
    ("firewall", FirewallData[Edge]),
    ("QOS", QosData[Edge]),
    ("deviceSettings", DeviceSettingsData),
)


@pytest.mark.parametrize(("module", "cls"), EDGE_SEGMENT_CASES)
def test_segment_on_an_edge_adds_the_entry_an_edge_document_naming_it_reads_to(
    module: str, cls: type[BaseModel]
) -> None:
    raw: Json = {"segments": [template_entry(module, GLOBAL)]}
    profile: Json = {
        "segments": [template_entry(module, GLOBAL), template_entry(module, GUEST)]
    }
    key = UnitKey(module, "edge")
    with edit_one(cls, raw, layer="edge", profile=profile) as (made, d):
        unit = cast("Any", made)
        guest = segment_entry(unit, "Guest")
        assert guest.segment.name == "Guest"
        with pytest.raises(DocumentError) as raised:
            _ = segment_entry(unit, "Voice")
        assert raised.value.rule == "no_item"
    segments = Path((FieldStep("segments"),))
    (added,) = d.edits()[key]
    assert isinstance(added, Add)
    assert (added.path, added.after) == (segments, ItemStep("Global Segment"))
    assert added.item == {"segment": GUEST}
    reads_back(d, key, cls, raw, profile)


def test_segment_in_a_view_of_an_edge_names_only_the_edges_segments() -> None:
    profile = firewall(
        {"segment": GLOBAL, "outbound": []}, {"segment": GUEST, "outbound": []}
    )
    held = view(FirewallData[Edge], firewall(), layer="edge", profile=profile)
    with pytest.raises(DocumentError) as raised:
        _ = segment_entry(held, "Guest")
    assert raised.value.rule == "no_item"


def test_a_write_to_the_profile_in_an_edge_draft_is_refused_at_the_line() -> None:
    raw, profile = firewall(), firewall(syslog_forwarding=True)
    with fw_edge(raw, profile) as (_, d):
        held = d.profile(EDGE_FW, FirewallData[Profile])
        assert held.syslog_forwarding is True
        with pytest.raises(DocumentError) as raised:
            held.syslog_forwarding = False
        assert raised.value.rule == "layer"
        assert raised.value.path == SYSLOG
        assert raised.value.data == {"layer": "profile"}
    assert d.edits() == {}


def test_a_profile_node_of_an_edge_draft_is_closed_with_the_block() -> None:
    raw, profile = firewall(), firewall(syslog_forwarding=True)
    with fw_edge(raw, profile) as (_, d):
        held = d.profile(EDGE_FW, FirewallData[Profile])
        segment = segment_entry(held, "Global Segment")
    with pytest.raises(DraftClosed):
        _ = held.syslog_forwarding
    with pytest.raises(DraftClosed):
        _ = segment.outbound
    with pytest.raises(DraftClosed):
        held.syslog_forwarding = False


def test_a_pinned_place_given_a_plain_value_keeps_its_pin() -> None:
    raw, profile = firewall(), firewall(syslog_forwarding=True)
    with fw_edge(raw, profile) as (fw, d):
        fw.syslog_forwarding.set_local(True)
        fw.syslog_forwarding = False
    assert d.edits() == {EDGE_FW: (Set(SYSLOG, ABSENT, after=False),)}
    assert d.pins() == {EDGE_FW: (SYSLOG,)}
    assert d.as_document(EDGE_FW) == {"syslog_forwarding": {"_pin": False}}
    reads_back(d, EDGE_FW, FirewallData[Edge], raw, profile)


def test_a_pinned_place_deleted_inherits_and_drops_its_pin() -> None:
    raw, profile = firewall(), firewall(syslog_forwarding=True)
    with fw_edge(raw, profile) as (fw, d):
        fw.syslog_forwarding.set_local(True)
        del fw.syslog_forwarding
    assert d.edits() == {}
    assert d.pins() == {}
    reads_back(d, EDGE_FW, FirewallData[Edge], raw, profile)


def test_a_pin_inside_a_removed_item_is_dropped() -> None:
    cos = cos_mapping(11)
    profile: Json = {
        "segments": [
            {"segment": {"name": "Guest"}, "rules": [], "cosMapping": cos},
        ]
    }
    raw: Json = {"segments": [{"segment": {"name": "Guest"}, "rules": []}]}
    with edit_one(QosData[Edge], raw, layer="edge", profile=profile) as (qos, d):
        _ = segment_entry(qos, "Guest").cos_mapping.localize()
        del items(qos.segments)["Guest"]
    assert d.pins() == {}
    reads_back(d, EDGE_QOS, QosData[Edge], raw, profile)


def test_an_intent_on_a_profile_unit_is_refused() -> None:
    raw = firewall()
    with edit_one(FirewallData[Profile], raw, layer="profile") as (fw, d):
        at = node_at(fw)
        assert at is not None
        field = schema_of(FirewallData[Profile]).field("syslog_forwarding")
        owned = replace(at, place=field_at(at, field), owner=at.place.node)
        for what in ("set_local", "inherit", "localize"):
            args = (True,) if what == "set_local" else ()
            with pytest.raises(DocumentError) as raised:
                _ = at.source.write(owned, Write(what, args))
            assert raised.value.rule == "layer"
            assert raised.value.path == SYSLOG
    assert d.edits() == {}


def test_a_held_owned_node_follows_its_renamed_segment() -> None:
    cos_a, cos_b = cos_mapping(11), cos_mapping(22)
    profile: Json = {
        "segments": [
            {"segment": {"name": "Guest"}, "rules": [], "cosMapping": cos_a},
            {"segment": {"name": "Voice"}, "rules": [], "cosMapping": cos_b},
        ]
    }
    raw: Json = {"segments": [{"segment": {"name": "Guest"}, "rules": []}]}
    with edit_one(QosData[Edge], raw, layer="edge", profile=profile) as (qos, d):
        cos = segment_entry(qos, "Guest").cos_mapping
        assert effective_of(cos).bulk.high.value == 11
        items(qos.segments)["Guest"].segment.name = "Voice"
        assert effective_of(cos).bulk.high.value == 22
        _ = cos.localize()
        assert cos.is_local
        assert effective_of(cos).bulk.high.value == 22
    voice = Path((FieldStep("segments"), ItemStep("Voice"), FieldStep("cosMapping")))
    assert d.pins() == {EDGE_QOS: (voice,)}
    reads_back(d, EDGE_QOS, QosData[Edge], raw, profile)


GUEST_ID = SegmentIdentity("Guest", 1, 11, uuid.UUID(int=0xA2))
NAMED_GLOBAL: Json = {
    "segmentId": 0,
    "name": "Global Segment",
    "type": "REGULAR",
    "segmentLogicalId": str(NAMES_GLOBAL.logical_id),
}


def named_reads_back(
    d: Draft, key: UnitKey, cls: type[BaseModel], raw: Json, ctx: Context
) -> None:
    root = schema_of(cls)
    reading = read_document(root, d.as_document(key), raw, ctx=ctx)
    assert plan_edits(root, raw, reading, ctx.scope) == d.edits().get(key, ())


def test_an_item_added_with_names_loaded_is_completed_with_them() -> None:
    raw: Json = {"segments": [{"segment": NAMED_GLOBAL, "outbound": []}]}
    key = UnitKey("firewall", "profile")
    ctx = context(Scope("profile", "firewall"), Names(NAMES_GLOBAL, GUEST_ID))
    with edit_one(FirewallData[Profile], raw, layer="profile", ctx=ctx) as (fw, d):
        entry = type(value_of(fw.segments[0]))
        fw.segments.append(
            entry.model_validate({"segment": {"name": "Guest"}, "outbound": []})
        )
    (added,) = d.edits()[key]
    assert isinstance(added, Add)
    assert is_dict(added.item)
    assert added.item["segment"] == {
        "name": "Guest",
        "segmentId": 1,
        "type": "REGULAR",
        "segmentLogicalId": str(GUEST_ID.logical_id),
    }
    named_reads_back(d, key, FirewallData[Profile], raw, ctx)


def test_an_edge_segment_with_names_loaded_reads_back_with_them() -> None:
    raw: Json = {"segments": [{"segment": NAMED_GLOBAL, "outbound": []}]}
    profile: Json = {
        "segments": [
            {"segment": NAMED_GLOBAL, "outbound": []},
            {"segment": GUEST, "outbound": []},
        ]
    }
    ctx = context(Scope("profile", "firewall"), Names(NAMES_GLOBAL, GUEST_ID))
    with edit_one(FirewallData[Edge], raw, layer="edge", profile=profile, ctx=ctx) as (
        fw,
        d,
    ):
        _ = segment_entry(fw, "Guest")
    (added,) = d.edits()[EDGE_FW]
    assert isinstance(added, Add)
    assert is_dict(added.item)
    assert added.item["segment"] == {
        "segmentId": 1,
        "name": "Guest",
        "type": "REGULAR",
        "segmentLogicalId": str(GUEST_ID.logical_id),
    }
    edge_ctx = replace(ctx, scope=Scope("edge", "firewall"), profile=profile)
    named_reads_back(d, EDGE_FW, FirewallData[Edge], raw, edge_ctx)


def test_a_set_local_dropping_a_field_no_document_states_is_refused_at_the_line() -> (
    None
):
    raw: Json = {"qoe": {"__extra": ""}}
    with edit_one(QosData[Edge], raw, layer="edge", profile={"qoe": {}}) as (qos, d):
        with pytest.raises(DocumentError) as raised:
            qos.qoe.set_local(QoeSettings.model_validate({}))
        assert raised.value.rule == "not_expressible"
        assert raised.value.path == Path((FieldStep("qoe"), FieldStep("__extra")))
    assert d.edits() == {}


def test_a_new_item_made_with_its_cos_mapping_marker_off_is_added_with_it_on() -> None:
    cos: Json = {"lsInputType": "bandwidth", "override": False}
    with edit_one(QosData[Edge], {"segments": []}, layer="edge", profile={}) as (
        qos,
        d,
    ):
        segment = {"segment": {"name": ""}, "cosMapping": cos}
        qos.segments = [QosSegment[Edge].model_validate(segment)]
    (added,) = d.edits()[EDGE_QOS]
    assert isinstance(added, Add)
    assert is_dict(added.item)
    written = added.item["cosMapping"]
    assert is_dict(written)
    assert (written["lsInputType"], written["override"]) == ("bandwidth", True)


def test_a_draft_stating_the_cos_mapping_marker_is_refused_at_the_line() -> None:
    cos: Json = {"lsInputType": "bandwidth", "override": True}
    raw: Json = {"segments": [{"segment": {"name": ""}, "cosMapping": cos}]}
    with edit_one(QosData[Edge], raw, layer="edge", profile={}) as (qos, d):
        held = cast("Any", items(qos.segments)[""]).cos_mapping
        with pytest.raises(DocumentError) as raised:
            held.override = False
        assert raised.value.rule == "marker_stated"
        assert raised.value.path == Path(
            (FieldStep("segments"), ItemStep(""), FieldStep("cosMapping"))
        ).child(FieldStep("override"))
    assert d.edits() == {}


def test_a_place_inherited_and_localized_again_reads_back_to_its_edits() -> None:
    raw: Json = {"serviceRateLimit": {"inputType": "percent", "value": 0}, "qoe": {}}
    profile: Json = {"serviceRateLimit": {"inputType": "percent"}, "qoe": {}}
    with edit_one(QosData[Edge], raw, layer="edge", profile=profile) as (qos, d):
        video = {"video": {"latency": {"yellow": 1, "red": 2}}}
        qos.qoe = QoeSettings.model_validate(video)
        del qos.service_rate_limit
        _ = qos.service_rate_limit.localize()
    value = Path((FieldStep("serviceRateLimit"), FieldStep("value")))
    assert by_path(d.edits()[EDGE_QOS])[value] == Set(value, 0, 1)
    reads_back(d, EDGE_QOS, QosData[Edge], raw, profile)


def test_a_place_localized_and_inherited_again_leaves_its_null_as_stored() -> None:
    raw, profile = firewall(firewall_logging_enabled=None), firewall()
    with fw_edge(raw, profile) as (fw, d):
        _ = fw.firewall_logging_enabled.localize()
        del fw.firewall_logging_enabled
    assert d.edits() == {}


def test_a_pinned_qos_object_holding_an_unknown_key_reads_back() -> None:
    raw: Json = {
        "serviceRateLimit": {"inputType": "percent"},
        "qoe": {"video": {"latency": {"yellow": 0, "red": 0}, "extra_0": None}},
    }
    profile: Json = {"serviceRateLimit": {"inputType": "percent"}, "qoe": {}}
    with edit_one(QosData[Edge], raw, layer="edge", profile=profile) as (qos, d):
        _ = qos.qoe.localize()
    reads_back(d, UnitKey("QOS", "edge"), QosData[Edge], raw, profile)


def test_a_pinned_firewall_object_holding_an_unknown_key_reads_back() -> None:
    raw: Json = {"services": {"localUi": {"enabled": False, "extra_0": None}}}
    profile: Json = {"services": {}}
    with edit_one(FirewallData[Edge], raw, layer="edge", profile=profile) as (fw, d):
        _ = fw.services.localize()
    reads_back(d, UnitKey("firewall", "edge"), FirewallData[Edge], raw, profile)


STORED_LOCAL_UI: Json = {"localUi": {"enabled": False, "laterRelease": 1}}
LOCAL_UI: Json = {"services": STORED_LOCAL_UI}


def test_a_pin_restating_a_stored_unknown_key_reads_back_unchanged() -> None:
    root = schema_of(FirewallData[Edge])
    document: Json = {"services": {"_pin": STORED_LOCAL_UI}}
    ctx = Context(Scope("edge", "firewall"), {"services": {}})
    reading = read_document(root, document, LOCAL_UI, ctx=ctx)
    assert reading.value == LOCAL_UI


@pytest.mark.parametrize(
    ("local_ui", "rule"),
    [
        ({"enabeld": True}, "unknown_key"),
        ({"_op": "remove"}, "directive"),
        ({"laterRelease": 2}, "unknown_key"),
    ],
)
def test_a_pin_stating_a_key_the_model_does_not_know_unlike_stored_is_refused(
    local_ui: Json, rule: str
) -> None:
    root = schema_of(FirewallData[Edge])
    document: Json = {"services": {"_pin": {"localUi": local_ui}}}
    ctx = Context(Scope("edge", "firewall"), {"services": {}})
    with pytest.raises(DocumentError) as raised:
        _ = read_document(root, document, LOCAL_UI, ctx=ctx)
    assert raised.value.rule == rule


@pytest.mark.parametrize(
    ("layer", "name", "value"),
    [("profile", "loopback_interfaces", {}), ("edge", "models", {})],
    ids=["edge-only in a profile draft", "profile-only in an edge draft"],
)
def test_a_field_of_the_other_layer_is_refused_at_the_line(
    layer: Layer, name: str, value: Json
) -> None:
    raw: Json = {"segments": []}
    with edit_one(DeviceSettingsData, raw, layer=layer) as (ds, d):
        wire = schema_of(DeviceSettingsData).field(name).wire
        with pytest.raises(DocumentError) as raised:
            setattr(ds, name, value)
        assert raised.value.rule == "layer"
        assert raised.value.path == Path((FieldStep(wire),))
    assert d.edits() == {}


@pytest.mark.parametrize("sibling_pin", [None, False, True])
def test_a_pin_in_a_segment_whose_id_changes_reads_back_as_a_pin(
    *, sibling_pin: bool | None
) -> None:
    zero: Json = {"high": {"value": 0}, "normal": {"value": 0}, "low": {"value": 0}}
    cos: Json = {"transactional": zero, "realtime": copy_json(zero)}
    raw: dict[str, Any] = {
        "segments": [{"segment": {"name": "1", "segmentId": 0}, "cosMapping": cos}],
        "serviceRateLimit": {"inputType": "percent"},
        "qoe": {},
    }
    if sibling_pin is not None:
        raw["segments"].append(
            {"segment": {"name": "Other", "segmentId": 2}, "cosMapping": copy_json(cos)}
        )
    profile: Json = {"serviceRateLimit": {"inputType": "percent"}, "qoe": {}}
    with edit_one(QosData[Edge], raw, layer="edge", profile=profile) as (q, d):
        segment = items(q.segments)["1"]
        segment.cos_mapping.localize()
        segment.segment.segment_id = 1
        if sibling_pin is not None:
            if sibling_pin:
                items(q.segments)["Other"].cos_mapping.localize()
            items(q.segments).move("Other", first=True)
    (changed_pin, *other_pins) = d.pins()[EDGE_QOS]
    assert changed_pin == Path(
        (FieldStep("segments"), ItemStep("1"), FieldStep("cosMapping"))
    )
    assert len(other_pins) == int(bool(sibling_pin))
    working = d.working(EDGE_QOS)
    assert is_dict(working)
    held = working["segments"]
    assert isinstance(held, list)
    pinned = {"1", *(("Other",) if sibling_pin else ())}
    for entry in held:
        assert is_dict(entry)
        segment, cos_held = entry["segment"], entry["cosMapping"]
        assert is_dict(segment)
        assert is_dict(cos_held)
        assert cos_held.get("override") is (True if segment["name"] in pinned else None)
    c6_holds(d, EDGE_QOS, schema_of(QosData[Edge]), raw, profile)


def test_a_removal_inside_an_object_removed_before_reads_back_in_its_form() -> None:
    routed: Json = {"name": "GE3", "addressing": {"type": "PPPOE", "username": "u"}}
    raw: Json = {
        "segments": [{"segment": {"segmentId": 0, "name": "S0", "type": "REGULAR"}}],
        "models": {"edge500": {"routedInterfaces": [routed]}},
    }
    with edit_one(DeviceSettingsData, raw, layer="profile") as (ds, d):
        ge3 = items(ds.models["edge500"].routed_interfaces)["GE3"]
        del ge3.addressing
        ge3.addressing.type_ = "PPPOE"
        del ge3.addressing.type_
    reads_back(d, UnitKey("deviceSettings", "profile"), DeviceSettingsData, raw, None)


def test_a_removal_two_levels_inside_a_removed_object_reads_back_in_its_form() -> None:
    multicast: Json = {"pim": {"enabled": True}, "pimHelloTimerSeconds": 5}
    raw: Json = {
        "segments": [{"segment": {"segmentId": 0, "name": "S0", "type": "REGULAR"}}],
        "models": {
            "edge500": {"routedInterfaces": [{"name": "GE3", "multicast": multicast}]}
        },
    }
    with edit_one(DeviceSettingsData, raw, layer="profile") as (ds, d):
        ge3 = items(ds.models["edge500"].routed_interfaces)["GE3"]
        del ge3.multicast
        ge3.multicast.pim.enabled = True
        ge3.multicast.pim.enabled = False
        del ge3.multicast.pim.enabled
    reads_back(d, UnitKey("deviceSettings", "profile"), DeviceSettingsData, raw, None)
