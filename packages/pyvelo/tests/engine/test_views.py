import uuid
from typing import Any, cast

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData, FirewallData, QosData
from pyvelo.client.models.configuration.firewall import FirewallSegment
from pyvelo.core.layers import Edge, Profile
from pyvelo.engine.json import Json, copy_json
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import MISSING
from pyvelo.engine.views import (
    ObjectNode,
    OwnedNode,
    ViewWriteError,
    items,
    value_of,
    view,
)

LOGICAL_ID = uuid.UUID("00000000-0000-4000-9000-000000000000")
WEB_ID = "11111111-1111-4111-9111-111111111111"
GLOBAL: Json = {
    "segmentId": 0,
    "name": "Global Segment",
    "segmentLogicalId": str(LOGICAL_ID),
    "type": "CDE",
}
GUEST: Json = {"segmentId": 1, "name": "Guest"}
OUTBOUND = Path(
    (FieldStep("segments"), ItemStep("Global Segment"), FieldStep("outbound"))
)


def fw_rule(name: str, **extra: Json) -> dict[str, Json]:
    return {"name": name, "match": {}, "action": {"allow_or_deny": "allow"}, **extra}


def firewall(*rules: dict[str, Json], **top: Json) -> Json:
    return {
        **top,
        "segments": [
            {"segment": GLOBAL, "outbound": list(rules)},
            {"segment": GUEST, "outbound": []},
        ],
    }


def qos() -> Json:
    return {"segments": [{"segment": GLOBAL, "rules": []}]}


def device_settings() -> Json:
    return {"segments": [{"segment": GLOBAL}, {"segment": GUEST}]}


def profile_firewall(raw: Json) -> FirewallData[Profile]:
    return view(FirewallData[Profile], raw, layer="profile")


def test_a_scalar_reads_as_its_type() -> None:
    held = profile_firewall(firewall(fw_rule("Web"), firewall_enabled=False))
    assert held.firewall_enabled is False
    descriptor = held.segment("Global Segment").segment
    assert descriptor.segment_id == 0
    assert descriptor.segment_logical_id == LOGICAL_ID
    assert descriptor.type_ == "CDE"
    assert type(descriptor.type_) is str
    assert held.segment("Global Segment").outbound[0].name == "Web"


def test_an_absent_field_reads_its_default() -> None:
    held = profile_firewall(firewall(fw_rule("Web")))
    assert held.syslog_forwarding is False
    ssh = held.services.ssh
    assert ssh is not MISSING
    assert ssh.enabled is False
    rule = held.segment("Global Segment").outbound[0]
    assert rule.security_service_group is None
    assert len(held.inbound) == 0


def test_a_list_is_indexed_and_iterated_as_a_list() -> None:
    held = profile_firewall(firewall(fw_rule("Web"), fw_rule("Mail")))
    outbound = held.segment("Global Segment").outbound
    assert len(outbound) == 2
    assert outbound[1].name == "Mail"
    assert outbound[-1].name == "Mail"
    assert [rule.name for rule in outbound] == ["Web", "Mail"]
    assert [segment.segment.name for segment in held.segments] == [
        "Global Segment",
        "Guest",
    ]


def test_items_selects_by_name_by_key_and_by_position() -> None:
    raw = firewall(fw_rule("Web", ruleLogicalId=WEB_ID), fw_rule("Mail"))
    held = profile_firewall(raw)
    rules = items(held.segment("Global Segment").outbound)
    assert rules["Mail"].name == "Mail"
    assert rules[WEB_ID].name == "Web"
    assert rules[1].name == "Mail"
    assert rules["#0"].name == "Web"
    assert rules.get("Nothing") is None
    assert "Web" in rules
    assert "Nothing" not in rules
    assert len(rules) == 2
    assert [rule.name for rule in rules] == ["Web", "Mail"]
    assert items(held.segments)["Guest"].segment.segment_id == 1


def test_a_name_held_by_two_items_is_refused_with_both_positions() -> None:
    held = profile_firewall(firewall(fw_rule("Web"), fw_rule("Web")))
    with pytest.raises(DocumentError) as raised:
        _ = items(held.segment("Global Segment").outbound)["Web"]
    assert raised.value.rule == "several_items"
    assert raised.value.path == OUTBOUND.child(ItemStep("Web"))
    assert raised.value.data["positions"] == [0, 1]


def test_a_selector_naming_nothing_is_refused() -> None:
    held = profile_firewall(firewall(fw_rule("Web")))
    rules = items(held.segment("Global Segment").outbound)
    with pytest.raises(DocumentError) as raised:
        _ = rules["Mail"]
    assert raised.value.rule == "no_item"
    assert raised.value.path == OUTBOUND.child(ItemStep("Mail"))
    with pytest.raises(DocumentError) as raised:
        _ = rules[3]
    assert raised.value.rule == "no_item"
    assert raised.value.path == OUTBOUND.child(AtStep(3))
    with pytest.raises(TypeError):
        _ = items(cast("list[Any]", cast("object", held.services)))


def test_segment_selects_the_entry_by_segment_name() -> None:
    held = profile_firewall(firewall(fw_rule("Web")))
    assert held.segment("Guest").segment.segment_id == 1
    shaped = view(QosData[Profile], qos(), layer="profile")
    assert shaped.segment("Global Segment").segment.segment_id == 0
    settings = view(DeviceSettingsData, device_settings(), layer="profile")
    assert settings.segment("Guest").segment.segment_id == 1
    with pytest.raises(DocumentError) as raised:
        _ = held.segment("Voice")
    assert raised.value.rule == "no_item"


def owned(value: object) -> OwnedNode:
    assert isinstance(value, OwnedNode)
    return value


def test_an_owned_place_on_an_edge_reads_local_and_inherited() -> None:
    profile = firewall(firewall_enabled=True, syslog_forwarding=True)
    edge = view(
        FirewallData[Edge],
        firewall(firewall_enabled=False),
        layer="edge",
        profile=profile,
    )
    assert edge.firewall_enabled.is_local
    assert edge.firewall_enabled.local is False
    assert owned(edge.firewall_enabled).value is False
    assert not edge.syslog_forwarding.is_local
    assert edge.syslog_forwarding.local is MISSING
    assert owned(edge.syslog_forwarding).value is True
    services = owned(edge.services).value
    assert isinstance(services, ObjectNode)
    assert cast("Any", services).ssh.enabled is False
    alone = view(FirewallData[Edge], firewall(), layer="edge")
    assert owned(alone.syslog_forwarding).value is False
    with pytest.raises(TypeError):
        _ = bool(edge.firewall_enabled)


def test_a_layered_class_needs_a_layer_that_agrees_with_it() -> None:
    with pytest.raises(ValueError, match="FirewallData"):
        _ = view(FirewallData, firewall())
    with pytest.raises(ValueError, match="FirewallData"):
        _ = view(FirewallData[Edge], firewall(), layer="profile")


def test_value_of_is_a_model_copy() -> None:
    raw = firewall(fw_rule("Web"), fw_rule("Mail"))
    held = profile_firewall(raw)
    segment = value_of(held.segment("Global Segment"))
    assert isinstance(segment, FirewallSegment)
    assert [rule.name for rule in segment.outbound] == ["Web", "Mail"]
    segment.outbound.clear()
    assert len(held.segment("Global Segment").outbound) == 2
    rules = value_of(held.segment("Global Segment").outbound)
    assert [rule.name for rule in rules] == ["Web", "Mail"]
    whole = value_of(held)
    assert isinstance(whole, FirewallData)
    assert raw == firewall(fw_rule("Web"), fw_rule("Mail"))


def test_a_view_does_not_follow_the_raw_json_it_was_given() -> None:
    raw = firewall(fw_rule("Web"))
    held = profile_firewall(raw)
    kept = copy_json(raw)
    assert isinstance(raw, dict)
    raw["segments"] = []
    assert held.segment("Global Segment").outbound[0].name == "Web"
    assert kept != raw


def test_every_write_through_a_view_raises() -> None:
    held = profile_firewall(firewall(fw_rule("Web")))
    segment = held.segment("Global Segment")
    rule = segment.outbound[0]
    with pytest.raises(ViewWriteError, match="edit"):
        held.syslog_forwarding = True
    with pytest.raises(ViewWriteError, match="edit"):
        del rule.name
    with pytest.raises(ViewWriteError, match="edit"):
        segment.outbound.append(value_of(rule))
    with pytest.raises(ViewWriteError, match="edit"):
        del segment.outbound[0]
    with pytest.raises(ViewWriteError, match="edit"):
        _ = items(segment.outbound).add(value_of(rule), first=True)
    with pytest.raises(ViewWriteError, match="edit"):
        items(segment.outbound).move("Web", last=True)
    with pytest.raises(ViewWriteError, match="edit"):
        del items(segment.outbound)["Web"]
    edge = view(FirewallData[Edge], firewall(), layer="edge")
    with pytest.raises(ViewWriteError, match="edit"):
        edge.firewall_enabled.set_local(True)
    with pytest.raises(ViewWriteError, match="edit"):
        edge.firewall_enabled.inherit()


def test_a_method_of_the_model_other_than_segment_names_value_of() -> None:
    held = profile_firewall(firewall(fw_rule("Web")))
    with pytest.raises(AttributeError, match="value_of"):
        _ = held.model_dump()
    with pytest.raises(AttributeError, match="value_of"):
        _ = held.segment("Global Segment").outbound[0].model_copy()
    with pytest.raises(AttributeError) as raised:
        _ = cast("Any", held).no_such_field
    assert "value_of" not in str(raised.value)
