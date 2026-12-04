import time
import uuid
from dataclasses import dataclass
from typing import Any, cast

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData, FirewallData, QosData
from pyvelo.client.models.configuration.firewall import (
    FirewallSegment,
    FirewallServices,
)
from pyvelo.core.layers import Edge, Profile
from pyvelo.engine.json import Json
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import MISSING
from pyvelo.engine.views import (
    ListNode,
    ViewWriteError,
    effective_of,
    items,
    segment_entry,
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
    descriptor = segment_entry(held, "Global Segment").segment
    assert descriptor.segment_id == 0
    assert descriptor.segment_logical_id == LOGICAL_ID
    assert descriptor.type_ == "CDE"
    assert type(descriptor.type_) is str
    assert segment_entry(held, "Global Segment").outbound[0].name == "Web"


def test_an_absent_field_reads_its_default() -> None:
    held = profile_firewall(firewall(fw_rule("Web")))
    assert held.syslog_forwarding is False
    ssh = held.services.ssh
    assert ssh is not MISSING
    assert ssh.enabled is False
    rule = segment_entry(held, "Global Segment").outbound[0]
    assert rule.security_service_group is None
    assert len(held.inbound) == 0


def test_a_list_is_indexed_and_iterated_as_a_list() -> None:
    held = profile_firewall(firewall(fw_rule("Web"), fw_rule("Mail")))
    outbound = segment_entry(held, "Global Segment").outbound
    assert len(outbound) == 2
    assert outbound[1].name == "Mail"
    assert outbound[-1].name == "Mail"
    assert [rule.name for rule in outbound] == ["Web", "Mail"]
    assert [segment.segment.name for segment in held.segments] == [
        "Global Segment",
        "Guest",
    ]


def test_a_list_indexed_by_a_name_points_to_items() -> None:
    held = profile_firewall(firewall(fw_rule("Web")))
    outbound = cast("Any", segment_entry(held, "Global Segment").outbound)
    with pytest.raises(TypeError, match=r"items\("):
        _ = outbound["Web"]


def test_items_selects_by_name_by_key_and_by_position() -> None:
    raw = firewall(fw_rule("Web", ruleLogicalId=WEB_ID), fw_rule("Mail"))
    held = profile_firewall(raw)
    rules = items(segment_entry(held, "Global Segment").outbound)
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
        _ = items(segment_entry(held, "Global Segment").outbound)["Web"]
    assert raised.value.rule == "several_items"
    assert raised.value.path == OUTBOUND.child(ItemStep("Web"))
    assert raised.value.data["positions"] == [0, 1]


def test_a_selector_naming_nothing_is_refused() -> None:
    held = profile_firewall(firewall(fw_rule("Web")))
    rules = items(segment_entry(held, "Global Segment").outbound)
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


def test_segment_entry_selects_the_entry_by_segment_name() -> None:
    held = profile_firewall(firewall(fw_rule("Web")))
    assert segment_entry(held, "Guest").segment.segment_id == 1
    shaped = view(QosData[Profile], qos(), layer="profile")
    assert segment_entry(shaped, "Global Segment").segment.segment_id == 0
    settings = view(DeviceSettingsData, device_settings(), layer="profile")
    assert segment_entry(settings, "Guest").segment.segment_id == 1
    with pytest.raises(DocumentError) as raised:
        _ = segment_entry(held, "Voice")
    assert raised.value.rule == "no_item"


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
    assert effective_of(edge.firewall_enabled) is False
    assert not edge.syslog_forwarding.is_local
    assert edge.syslog_forwarding.local is MISSING
    assert effective_of(edge.syslog_forwarding) is True
    services = effective_of(edge.services)
    assert isinstance(services, FirewallServices)
    ssh = services.ssh
    assert ssh is not MISSING
    assert ssh.enabled is False
    alone = view(FirewallData[Edge], firewall(), layer="edge")
    assert effective_of(alone.syslog_forwarding) is False
    with pytest.raises(TypeError, match="effective_of"):
        _ = value_of(edge.syslog_forwarding)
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
    segment = value_of(segment_entry(held, "Global Segment"))
    assert isinstance(segment, FirewallSegment)
    assert [rule.name for rule in segment.outbound] == ["Web", "Mail"]
    again = value_of(segment_entry(held, "Global Segment"))
    assert again == segment
    assert again is not segment
    assert again.outbound is not segment.outbound
    assert again.outbound[0] is not segment.outbound[0]
    rules = value_of(segment_entry(held, "Global Segment").outbound)
    assert [rule.name for rule in rules] == ["Web", "Mail"]
    whole = value_of(held)
    assert isinstance(whole, FirewallData)
    assert raw == firewall(fw_rule("Web"), fw_rule("Mail"))


def test_a_view_does_not_follow_the_raw_json_it_was_given() -> None:
    raw = firewall(fw_rule("Web"))
    held = profile_firewall(raw)
    assert isinstance(raw, dict)
    raw["segments"] = []
    assert segment_entry(held, "Global Segment").outbound[0].name == "Web"


def test_every_write_through_a_view_raises() -> None:
    held = profile_firewall(firewall(fw_rule("Web")))
    segment = segment_entry(held, "Global Segment")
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
        _ = segment_entry(held, "Global Segment").outbound[0].model_copy()
    with pytest.raises(AttributeError) as raised:
        _ = cast("Any", held).no_such_field
    assert "value_of" not in str(raised.value)


def qos_segment(**fields: Json) -> Json:
    return {"segments": [{"segment": GLOBAL, "rules": [], **fields}]}


def test_an_absent_default_below_an_item_reads_at_its_real_path() -> None:
    held = view(QosData[Profile], qos_segment(webProxy={}), layer="profile")
    segment = segment_entry(held, "Global Segment")
    high = segment.cos_mapping.transactional.high
    assert high.value == 20
    assert high.ratelimit is False
    at = Path((FieldStep("segments"), ItemStep("Global Segment")))
    with pytest.raises(ViewWriteError) as raised:
        high.value = 21
    assert raised.value.path == at.child(FieldStep("cosMapping")).child(
        FieldStep("transactional")
    ).child(FieldStep("high")).child(FieldStep("value"))
    proxy = segment.web_proxy
    assert proxy is not MISSING
    providers = items(proxy.providers)
    with pytest.raises(DocumentError) as missing:
        _ = providers["Zscaler"]
    assert missing.value.rule == "no_item"
    assert missing.value.path == at.child(FieldStep("webProxy")).child(
        FieldStep("providers")
    ).child(ItemStep("Zscaler"))
    guest = segment_entry(profile_firewall(firewall()), "Guest")
    assert len(guest.outbound) == 0


def big_qos_profile(count: int) -> Json:
    rules: list[Json] = [
        {"name": f"Rule {i}", "match": {}, "action": {}} for i in range(count)
    ]
    return qos_segment(rules=rules)


def levels(high: int, normal: int) -> Json:
    return {
        "high": {"value": high, "ratelimit": False},
        "normal": {"value": normal, "ratelimit": False},
        "low": {"value": 1, "ratelimit": False},
    }


def test_an_owned_place_reads_the_profile_value_it_inherits() -> None:
    mapping: Json = {
        "transactional": levels(20, 7),
        "realtime": levels(35, 15),
        "bulk": levels(1, 5),
        "lsInputType": "weight",
    }
    profile = qos_segment(cosMapping=mapping)
    edge = view(QosData[Edge], qos_segment(), layer="edge", profile=profile)
    held = segment_entry(edge, "Global Segment").cos_mapping
    assert not held.is_local
    assert effective_of(held).bulk.high.value == 1


@pytest.mark.slow
def test_reading_an_inherited_place_does_not_copy_the_profile() -> None:
    edge = view(
        QosData[Edge], qos_segment(), layer="edge", profile=big_qos_profile(2000)
    )
    start = time.perf_counter()
    for _ in range(20):
        _ = effective_of(segment_entry(edge, "Global Segment").cos_mapping)
    assert time.perf_counter() - start < 0.05


@dataclass
class _Plain:
    segments: list[str]


def test_segment_entry_selects_a_view_entry_by_name_and_refuses_a_plain_model() -> None:
    viewed = view(DeviceSettingsData, device_settings(), layer="profile")
    assert segment_entry(viewed, "Guest").segment.segment_id == 1
    with pytest.raises(TypeError, match="takes a module node"):
        _ = segment_entry(_Plain([]), "Guest")


def test_a_list_node_offers_no_segment_of_its_own() -> None:
    assert not hasattr(ListNode, "segment")
