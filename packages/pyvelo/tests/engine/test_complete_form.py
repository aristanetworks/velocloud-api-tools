import functools
from typing import cast

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.client.models.configuration.device_settings.common import InterfaceL2
from pyvelo.client.models.configuration.device_settings.segment import (
    DeviceSegment,
    EdgeDirectSite,
    EdgeDirectSiteData,
)
from pyvelo.engine.change import three_way
from pyvelo.engine.diff import diff
from pyvelo.engine.document import Context, nest, plan_edits, read_document, target
from pyvelo.engine.export import named
from pyvelo.engine.fallbacks import Fallback, fallback
from pyvelo.engine.grammar import parse, unparse
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.owned import OwnedPlace, configuration_documents
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import (
    COMPLETE_REDUNDANT,
    FORM_UNKNOWN,
    UNSTATED_WITHOUT_DEFAULT,
    DocumentError,
)
from pyvelo.engine.schema import Object, schema_of

from .document_support import (
    COS_MAPPING,
    EDGE_QOS,
    PROFILE_QOS,
    QOS,
    QOS_RULE,
    RULES,
    built_rule,
    profile_for,
    qos,
    rules_of,
    with_segment,
)
from .test_target_lists import ACTION, names_of, object_map, rule
from .test_wan_links import COMCAST, COMCAST_NET, EDGE_WAN, MPLS, MPLS_NET, WAN


def test_form_complete_is_recorded_and_removed_by_parse() -> None:
    parsed = parse(QOS, {"_form": "complete", "segments": []}, PROFILE_QOS)
    assert parsed.form == "complete"
    assert unparse(parsed) == {"_form": "complete", "segments": []}


def test_a_document_without_form_is_a_patch() -> None:
    parsed = parse(QOS, {"segments": []}, PROFILE_QOS)
    assert parsed.form == "patch"
    assert unparse(parsed) == {"segments": []}


def test_form_unknown_is_refused() -> None:
    with pytest.raises(DocumentError) as raised:
        parse(QOS, {"_form": "full"}, PROFILE_QOS)
    assert (raised.value.rule, raised.value.path) == (
        "form_unknown",
        Path((FieldStep("_form"),)),
    )
    assert raised.value.data == {"value": "full", "why": FORM_UNKNOWN}


def test_form_below_the_top_is_refused_as_a_directive() -> None:
    stored = qos(built_rule(rule("a")))
    document: Json = {"segments": [{"_form": "complete"}]}
    with pytest.raises(DocumentError) as raised:
        read_document(QOS, document, stored, ctx=Context(PROFILE_QOS))
    assert raised.value.rule == "directive"


def test_form_at_the_top_of_a_document_read_at_an_address_stays_at_the_top() -> None:
    nested = nest(RULES, {"_form": "complete", "x": 1})
    assert is_dict(nested)
    assert nested["_form"] == "complete"


def test_form_at_an_address_applies_to_the_place_at_the_address() -> None:
    stored = qos(built_rule(rule("a")))
    reading = read_document(
        QOS, {"_form": "complete"}, stored, ctx=Context(PROFILE_QOS), at=RULES
    )
    assert reading.value == qos()


def test_form_at_a_text_address_naming_an_item_by_key_applies_there() -> None:
    stored = qos(built_rule(rule("a")))
    at = 'segments["Global Segment"].rules'
    reading = read_document(
        QOS, {"_form": "complete"}, stored, ctx=Context(PROFILE_QOS), at=at
    )
    assert reading.value == qos()


def test_form_beside_module_names_is_copied_into_each_module() -> None:
    split = configuration_documents({"_form": "complete", "QOS": {}, "firewall": {}})
    assert split == {"QOS": {"_form": "complete"}, "firewall": {"_form": "complete"}}


def _sla_owner() -> Object:
    return cast("Object", QOS_RULE.field("action").node)


EDGE_DS = Scope(layer="edge", module="deviceSettings")
PROFILE_DS = Scope(layer="profile", module="deviceSettings")
ROOT_DS = schema_of(DeviceSettingsData)
ROOT_DS_SEGMENT = schema_of(DeviceSegment)


@pytest.mark.parametrize(
    ("obj", "attr", "scope", "expected"),
    [
        (schema_of(DeviceSettingsData), "ntp", EDGE_DS, Fallback("inherit")),
        (
            schema_of(EdgeDirectSiteData),
            "use_custom_source_ip",
            PROFILE_DS,
            Fallback("value", value=False),
        ),
        (schema_of(InterfaceL2), "mtu", PROFILE_DS, Fallback("value", value=1500)),
        (_sla_owner(), "sla", EDGE_QOS, Fallback("absent")),
        (QOS_RULE, "name", PROFILE_QOS, Fallback("none")),
        (
            schema_of(EdgeDirectSiteData),
            "inner_cidr_ip",
            PROFILE_DS,
            Fallback("none"),
        ),
    ],
    ids=["inherit", "reset", "default", "absent", "required", "reset_without_value"],
)
def test_fallback_order_on_each_kind_of_field(
    obj: Object, attr: str, scope: Scope, expected: Fallback
) -> None:
    named = obj.field(attr)
    assert fallback(obj, named, scope) == expected


@pytest.mark.parametrize(
    "document",
    [
        {"QOS": {"_form": "complete"}},
        {"_form": "complete", "QOS": {"_form": "complete"}},
    ],
    ids=["module_only", "doubled"],
)
def test_form_inside_a_module_of_a_configuration_is_refused(
    document: dict[str, Json],
) -> None:
    with pytest.raises(DocumentError) as raised:
        configuration_documents(document)
    assert (raised.value.rule, raised.value.path) == (
        "directive",
        Path((FieldStep("QOS"), FieldStep("_form"))),
    )


def _complete(root: Object, stored: Json, scope: Scope) -> dict[str, Json]:
    exported = named(root, stored, scope)
    assert is_dict(exported)
    return exported


def _segment(document: dict[str, Json]) -> dict[str, Json]:
    segments = document["segments"]
    assert is_list(segments)
    found = segments[0]
    assert is_dict(found)
    return found


def _rule_of(document: dict[str, Json], index: int = 0) -> dict[str, Json]:
    found = _segment(document)["rules"]
    assert is_list(found)
    item = found[index]
    assert is_dict(item)
    return item


def _action(item: Json) -> dict[str, Json]:
    assert is_dict(item)
    found = item["action"]
    assert is_dict(found)
    return found


def test_a_left_out_field_reads_as_its_default() -> None:
    action = {**cast("dict[str, Json]", ACTION), "edgeToEdgeEncryption": False}
    stored = qos(built_rule(rule("a", action=action)))
    document = _complete(QOS, stored, PROFILE_QOS)
    del _action(_rule_of(document))["edge_to_edge_encryption"]
    value = target(QOS, document, stored, ctx=Context(PROFILE_QOS))
    assert _action(rules_of(value)[0])["edgeToEdgeEncryption"] is True


def test_a_left_out_field_of_a_stated_item_reads_as_its_template_gives_it() -> None:
    template = _action(built_rule(rule("a")))["sla"]
    held: Json = {"latencyMs": "100", "jitterMs": "5", "lossPct": "1.0"}
    action = {**cast("dict[str, Json]", ACTION), "sla": held}
    stored = qos(built_rule(rule("a", action=action)))
    document = _complete(QOS, stored, PROFILE_QOS)
    del _action(_rule_of(document))["sla"]
    value = target(QOS, document, stored, ctx=Context(PROFILE_QOS))
    assert _action(rules_of(value)[0])["sla"] == template != held


def test_a_complete_document_with_an_added_item_applied_twice_changes_nothing() -> None:
    stored = qos(built_rule(rule("b")))
    document = _complete(QOS, stored, PROFILE_QOS)
    _segment(document)["rules"] = [{"name": "a"}]
    ctx = Context(PROFILE_QOS)
    once = target(QOS, document, stored, ctx=ctx)
    twice = read_document(QOS, document, once, ctx=ctx)
    assert plan_edits(QOS, once, twice, PROFILE_QOS) == ()
    assert twice.value == once


def test_an_added_interface_read_again_reads_its_sections_as_their_defaults() -> None:
    root = schema_of(DeviceSettingsData)
    stored: Json = {
        "models": {"edge6X0": {"routedInterfaces": [{"name": "GE3", "segmentId": -1}]}}
    }
    document: Json = {
        "_form": "complete",
        "models": {"edge6X0": {"routed_interfaces": [{"name": "LAG0"}]}},
    }
    ctx = Context(PROFILE_DS)
    once = target(root, document, stored, ctx=ctx)
    twice = read_document(root, document, once, ctx=ctx)
    assert plan_edits(root, once, twice, PROFILE_DS) == ()


def test_a_merged_segment_keeps_the_ids_of_its_rules() -> None:
    stored = qos(built_rule(rule("a", ruleLogicalId="L1")))
    document = _complete(QOS, stored, PROFILE_QOS)
    _rule_of(document)["match"] = {"dscp": 10}
    value = target(QOS, document, stored, ctx=Context(PROFILE_QOS))
    found = rules_of(value)[0]
    assert is_dict(found)
    assert found["ruleLogicalId"] == "L1"


def test_a_left_out_list_with_an_empty_default_is_emptied() -> None:
    stored = qos(built_rule(rule("a")), built_rule(rule("b")))
    document = _complete(QOS, stored, PROFILE_QOS)
    del _segment(document)["rules"]
    value = target(QOS, document, stored, ctx=Context(PROFILE_QOS))
    assert rules_of(value) == []


def test_a_stated_list_deletes_the_items_it_leaves_out() -> None:
    stored = qos(built_rule(rule("a")), built_rule(rule("b")))
    document = _complete(QOS, stored, PROFILE_QOS)
    rules = _segment(document)["rules"]
    assert is_list(rules)
    _segment(document)["rules"] = rules[:1]
    value = target(QOS, document, stored, ctx=Context(PROFILE_QOS))
    assert names_of(value) == ["a"]


def test_a_stated_item_merges_over_its_stored_item_keeping_its_ids() -> None:
    held = built_rule(rule("a", match={"dscp": 10}, ruleLogicalId="L1"))
    stored = qos(held)
    document = _complete(QOS, stored, PROFILE_QOS)
    _segment(document)["rules"] = [{"name": "a"}]
    value = target(QOS, document, stored, ctx=Context(PROFILE_QOS))
    found = rules_of(value)[0]
    assert is_dict(found)
    assert found["ruleLogicalId"] == "L1"
    match = found["match"]
    assert is_dict(match)
    assert match["dscp"] == -1


def test_a_left_out_optional_object_without_a_default_reads_as_absent() -> None:
    stored: Json = {"autoSimSwitchover": {}}
    document: Json = {"_form": "complete"}
    edge = Scope("edge", "deviceSettings")
    assert target(ROOT_DS, document, stored, ctx=Context(edge)) == {}


def test_a_left_out_ecmp_section_on_a_profile_reads_as_its_default() -> None:
    default = fallback(ROOT_DS_SEGMENT, ROOT_DS_SEGMENT.field("ecmp"), PROFILE_DS)
    assert default.kind == "value"
    assert is_dict(default.value)
    ecmp = {**default.value, "maximumPaths": 4}
    stored: Json = {"segments": [{"segment": {"segmentId": 0}, "ecmp": ecmp}]}
    document: Json = {"_form": "complete", "segments": [{"segment": {"segment_id": 0}}]}
    value = target(ROOT_DS, document, stored, ctx=Context(PROFILE_DS))
    assert is_dict(value)
    (segment,) = cast("list[Json]", value["segments"])
    assert is_dict(segment)
    assert segment["ecmp"] == default.value


def test_a_left_out_required_field_without_default_is_refused() -> None:
    stored = with_segment(qos(built_rule(rule("a"))), cosMapping=COS_MAPPING)
    document = _complete(QOS, stored, PROFILE_QOS)
    mapping = _segment(document)["cos_mapping"]
    assert is_dict(mapping)
    transactional = mapping["transactional"]
    assert is_dict(transactional)
    high = transactional["high"]
    assert is_dict(high)
    del high["value"]
    with pytest.raises(DocumentError) as raised:
        read_document(QOS, document, stored, ctx=Context(PROFILE_QOS))
    assert raised.value.rule == "unstated_without_default"
    assert raised.value.path.steps[-4:] == (
        FieldStep("cosMapping"),
        FieldStep("transactional"),
        FieldStep("high"),
        FieldStep("value"),
    )
    assert raised.value.data == {"field": "value", "why": UNSTATED_WITHOUT_DEFAULT}


SITE: Json = {
    "logicalId": "11111111-1111-4111-8111-111111111111",
    "data": {
        "enabled": True,
        "linkInternalLogicalId": "22222222-2222-4222-8222-222222222222",
        "interfaceLogicalName": "GE3",
    },
}


def test_a_left_out_reset_without_a_value_is_refused() -> None:
    site = schema_of(EdgeDirectSite)
    document = _complete(site, SITE, Scope())
    data = document["data"]
    assert is_dict(data)
    del data["interface_logical_name"]
    with pytest.raises(DocumentError) as raised:
        read_document(site, document, SITE)
    assert (raised.value.rule, raised.value.path) == (
        "unstated_without_default",
        Path((FieldStep("data"), FieldStep("interfaceLogicalName"))),
    )
    assert raised.value.data["field"] == "interface_logical_name"
    assert "state a replacement or delete the site" in str(raised.value.data["why"])


def test_a_complete_list_keeps_vco_generated_items() -> None:
    stored: Json = {"links": [MPLS, COMCAST], "networks": [MPLS_NET, COMCAST_NET]}
    document = _complete(WAN, stored, EDGE_WAN)
    links = document["links"]
    assert is_list(links)
    document["links"] = [
        item for item in links if is_dict(item) and item.get("name") == "MPLS"
    ]
    value = read_document(WAN, document, stored, ctx=Context(EDGE_WAN)).value
    assert is_dict(value)
    assert value["links"] == [MPLS, COMCAST]
    assert value["networks"] == [MPLS_NET, COMCAST_NET]


def _outcome(document: Json, stored: Json, ctx: Context) -> Json:
    try:
        return target(QOS, document, stored, ctx=ctx)
    except DocumentError as error:
        return error.rule


def test_a_complete_edge_document_without_a_profile_reads_as_a_null_would() -> None:
    held: Json = {"enabled": True, "inputType": "percent", "value": 40}
    base = qos(built_rule(rule("a"), EDGE_QOS))
    assert is_dict(base)
    stored: Json = {**base, "serviceRateLimit": held}
    ctx = Context(EDGE_QOS)
    exported = named(QOS, stored, EDGE_QOS, profile=profile_for(EDGE_QOS))
    assert is_dict(exported)
    document = dict(exported)
    del document["service_rate_limit"]
    assert _outcome(document, stored, ctx) == _outcome(
        {"service_rate_limit": None}, stored, ctx
    )


@pytest.mark.parametrize("option", ["owns", "resets", "enforce"])
def test_owns_resets_or_enforce_off_with_a_complete_document_are_refused(
    option: str,
) -> None:
    stored = qos(built_rule(rule("a")))
    after = _complete(QOS, stored, PROFILE_QOS)
    places = (OwnedPlace(RULES),)
    call = {
        "owns": functools.partial(three_way, owns=places),
        "resets": functools.partial(three_way, resets=places),
        "enforce": functools.partial(three_way, enforce=False),
    }[option]
    with pytest.raises(DocumentError) as raised:
        call(QOS, {}, after, stored, ctx=Context(PROFILE_QOS))
    assert (raised.value.rule, raised.value.path) == ("complete_redundant", Path())
    assert raised.value.data == {"option": option, "why": COMPLETE_REDUNDANT}


def test_three_way_with_a_complete_after_reads_as_the_two_way_target() -> None:
    first = built_rule(rule("a"))
    _action(first)["edgeToEdgeEncryption"] = False
    now = qos(first, built_rule(rule("b")))
    before = named(QOS, now, PROFILE_QOS)
    after = _complete(QOS, now, PROFILE_QOS)
    rules = _segment(after)["rules"]
    assert is_list(rules)
    _segment(after)["rules"] = rules[:1]
    del _action(rules[0])["edge_to_edge_encryption"]
    ctx = Context(PROFILE_QOS)
    payload = three_way(QOS, before, after, now, ctx=ctx).payload
    assert diff(QOS, payload, target(QOS, after, now, ctx=ctx), PROFILE_QOS) == ()


def test_a_stated_map_keeps_only_the_entries_it_names() -> None:
    root, field, entry = object_map()
    stored: Json = {
        field.wire: {
            "a": {"cidrIp": "10.0.0.1", "description": "d"},
            "b": {"cidrIp": "10.0.0.2"},
        }
    }
    document: Json = {"_form": "complete", field.wire: {"a": {"cidrIp": "10.0.0.1"}}}
    value = target(root, document, stored)
    assert is_dict(value)
    entries = value[field.wire]
    assert is_dict(entries)
    assert set(entries) == {"a"}
    left = fallback(entry, entry.field("description"), Scope())
    assert entries["a"] == (
        {"cidrIp": "10.0.0.1"}
        if left.kind == "absent"
        else {"cidrIp": "10.0.0.1", "description": left.value}
    )


ZSCALER: Json = {
    "override": False,
    "enabled": True,
    "vendor": "zscaler",
    "cloud": "zscloud.net",
    "provider": {"ref": None, "logicalId": None},
    "location": {"name": None},
    "subLocations": [],
}


@pytest.mark.parametrize("document", [{}, {"zscaler": {}}])
def test_a_left_out_zscaler_config_on_an_edge_inherits_the_profiles(
    document: dict[str, Json],
) -> None:
    assert is_dict(ZSCALER)
    profile: Json = {"zscaler": {"config": ZSCALER}}
    held: Json = {"zscaler": {"config": {**ZSCALER, "override": True, "cloud": "a"}}}
    ctx = Context(EDGE_DS, profile=profile)
    root = schema_of(DeviceSettingsData)
    handed_back = target(root, {"zscaler": {"config": None}}, held, ctx=ctx)
    after = target(root, {"_form": "complete", **document}, held, ctx=ctx)
    assert is_dict(after)
    assert is_dict(handed_back)
    assert after["zscaler"] == handed_back["zscaler"]
    zscaler = after["zscaler"]
    assert is_dict(zscaler)
    assert zscaler["config"] == {**ZSCALER, "override": False, "cloud": "a"}


GLOBAL_SEGMENT: Json = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}
FILTER_IDS = (
    "00000000-0000-4000-9000-0000000000f0",
    "00000000-0000-4000-9000-0000000000f1",
)


def _bgp_stored(*, enabled: bool) -> Json:
    filters: list[Json] = [
        {"id": ident, "name": f"F{index}", "rules": []}
        for index, ident in enumerate(FILTER_IDS)
    ]
    bgp: Json = {"enabled": enabled, "filters": filters}
    return {"segments": [{"segment": GLOBAL_SEGMENT, "bgp": bgp}]}


def _filter_names(value: Json) -> list[Json]:
    bgp = _segment(cast("dict[str, Json]", value))["bgp"]
    assert is_dict(bgp)
    filters = bgp["filters"]
    assert is_list(filters)
    return [f["name"] for f in filters if is_dict(f)]


def _bgp_document(filters: Json, **held: Json) -> Json:
    bgp: Json = {**held, "filters": filters}
    segment: Json = {"segment": {"segment_id": 0}, "bgp": bgp}
    return {"_form": "complete", "segments": [segment]}


@pytest.mark.parametrize(
    "filters", [{"F0": {}}, [{"name": "F0"}]], ids=["item_operations", "plain_list"]
)
def test_bgp_filters_while_bgp_is_off_read_either_form_exactly(filters: Json) -> None:
    stored = _bgp_stored(enabled=False)
    value = target(ROOT_DS, _bgp_document(filters), stored, ctx=Context(PROFILE_DS))
    assert _filter_names(value) == ["F0"]


@pytest.mark.parametrize(
    "filters", [{"F0": {}}, [{"name": "F0"}]], ids=["item_operations", "plain_list"]
)
def test_a_list_left_out_as_its_default_reads_either_form_exactly(
    filters: Json,
) -> None:
    stored = _bgp_stored(enabled=True)
    document = _bgp_document(filters, enabled=True)
    value = target(ROOT_DS, document, stored, ctx=Context(PROFILE_DS))
    assert _filter_names(value) == ["F0"]
