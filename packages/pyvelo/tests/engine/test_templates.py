import re
from importlib.resources import files
from typing import cast

import pytest
from pyvelo.engine import template_files, templates
from pyvelo.engine.diff import diff
from pyvelo.engine.document import Context, nest, read_document
from pyvelo.engine.json import ABSENT, Absent, Json, copy_json, is_dict, is_list
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Place, Scope, field_place, item_place, root_place
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import MODULE_ROOTS, Object, check_value, schema_of
from pyvelo.engine.template_files import TABLE, Template
from pyvelo.engine.templates import template_for, templated

from .document_support import (
    EDGE_FW,
    EDGE_QOS,
    FIREWALL,
    PROFILE_FW,
    PROFILE_QOS,
    QOS,
    RULES,
    built_rule,
    over,
    qos,
    rules_of,
    rules_place,
)
from .test_target_lists import rule

GLOBAL = ItemStep("Global Segment")
OUTBOUND = Path((FieldStep("segments"), GLOBAL, FieldStep("outbound")))
SEGMENT: dict[str, Json] = {"segmentId": 0, "name": "Global Segment"}
ROUTES = ("edge2EdgeRouteAction", "edge2DataCenterRouteAction", "edge2CloudRouteAction")
SCHEDULERS = ("txScheduler", "rxScheduler")
SCHEDULER_KEYS = (
    "bandwidth",
    "bandwidthCapPct",
    "burst",
    "latency",
    "priority",
    "queueLen",
)
MATCH_KEYS = (
    "appid",
    "classid",
    "dscp",
    "dip",
    "sip",
    "dsm",
    "ssm",
    "dport_low",
    "dport_high",
    "sport_low",
    "sport_high",
    "proto",
    "os_version",
    "svlan",
    "dvlan",
    "hostname",
)
EDGE_REQUIRES = (
    "name",
    *(f"match.{key}" for key in MATCH_KEYS),
    "action.routeType",
    "action.QoS.type",
    *(
        f"action.QoS.{scheduler}.{key}"
        for scheduler in SCHEDULERS
        for key in SCHEDULER_KEYS
    ),
    *(
        f"action.{route}.{key}"
        for route in ROUTES
        for key in ("linkPolicy", "routePolicy", "routeCfg")
    ),
)
STATED_QOS: dict[str, Json] = {
    "match": {"appid": 5},
    "action": {"QoS": {"rxScheduler": {"priority": "high"}}},
}
STATED_FIREWALL: dict[str, Json] = {
    "action": {"allow_or_deny": "deny"},
    "match": {"dport_low": 22, "dport_high": 22},
}
STORED_FIREWALL: dict[str, Json] = {
    "segments": [{"segment": copy_json(SEGMENT), "outbound": []}],
}


def firewall_place() -> Place:
    segments = field_place(root_place(FIREWALL), FIREWALL.field("segments"))
    segment = item_place(segments, AtStep(0))
    assert isinstance(segment.node, Object)
    return item_place(field_place(segment, segment.node.field("outbound")), AtStep(0))


def qos_place() -> Place:
    return item_place(rules_place(), AtStep(0))


def outbound_of(value: Json) -> list[Json]:
    assert is_dict(value)
    segments = value["segments"]
    assert is_list(segments)
    segment = segments[0]
    assert is_dict(segment)
    outbound = segment["outbound"]
    assert is_list(outbound)
    return outbound


def at(value: Json, dotted: str) -> Json | Absent:
    found: Json | Absent = value
    for step in dotted.split("."):
        if not is_dict(found) or step not in found:
            return ABSENT
        found = found[step]
    return found


def added_qos(scope: Scope, stated: dict[str, Json] = STATED_QOS) -> dict[str, Json]:
    document = nest(RULES, {"Voice": {"_op": "add", **stated}})
    value = read_document(QOS, document, qos(), ctx=Context(scope)).value
    (added,) = rules_of(value)
    assert is_dict(added)
    return added


def added_firewall(
    scope: Scope, stated: dict[str, Json] = STATED_FIREWALL
) -> dict[str, Json]:
    document = nest(OUTBOUND, {"block": {"_op": "add", **stated}})
    reading = read_document(FIREWALL, document, STORED_FIREWALL, ctx=Context(scope))
    (added,) = outbound_of(reading.value)
    assert is_dict(added)
    return added


def template_of(place: Place, scope: Scope) -> dict[str, Json]:
    found = template_for(place, scope)
    assert is_dict(found)
    return found


QOS_SCOPES = [PROFILE_QOS, EDGE_QOS]
FIREWALL_SCOPES = [PROFILE_FW, EDGE_FW]


@pytest.mark.parametrize("scope", QOS_SCOPES)
def test_an_added_business_policy_rule_is_the_template_with_the_stated_values_on_top(
    scope: Scope,
) -> None:
    added = added_qos(scope)
    expected = over(template_of(qos_place(), scope), {"name": "Voice", **STATED_QOS})
    assert added == expected
    assert at(added, "match.appid") == 5
    assert at(added, "action.QoS.rxScheduler.priority") == "high"
    assert at(added, "action.QoS.txScheduler.priority") == "low"


@pytest.mark.parametrize("scope", FIREWALL_SCOPES)
def test_an_added_firewall_rule_is_the_template_with_the_stated_values_on_top(
    scope: Scope,
) -> None:
    added = added_firewall(scope)
    template = template_of(firewall_place(), scope)
    for key in ("sipV6", "dipV6"):
        del cast("dict[str, Json]", template["match"])[key]
    expected = over(template, {"name": "block", **STATED_FIREWALL})
    assert added == expected
    assert at(added, "action.allow_or_deny") == "deny"
    assert at(added, "match.dport_low") == 22
    assert at(added, "match.ipVersion") == "IPv4"


@pytest.mark.parametrize("scope", QOS_SCOPES)
def test_every_key_the_edge_requires_is_in_an_added_business_policy_rule(
    scope: Scope,
) -> None:
    added = added_qos(scope, {"match": {}, "action": {"QoS": {}}})
    assert [key for key in EDGE_REQUIRES if at(added, key) is ABSENT] == []
    assert at(added, "match.ipVersion") == "IPv4v6"


@pytest.mark.parametrize("scope", QOS_SCOPES)
def test_an_added_business_policy_rule_passes_the_schema(scope: Scope) -> None:
    added = added_qos(scope)
    assert check_value(QOS, qos(added), scope.layer) == ()


@pytest.mark.parametrize("scope", FIREWALL_SCOPES)
def test_an_added_firewall_rule_passes_the_schema(scope: Scope) -> None:
    added = added_firewall(scope)
    value: Json = {"segments": [{"segment": SEGMENT, "outbound": [added]}]}
    assert check_value(FIREWALL, value, scope.layer) == ()


@pytest.mark.parametrize("scope", QOS_SCOPES)
def test_a_stated_value_wins_over_the_template_even_when_it_is_null_or_false(
    scope: Scope,
) -> None:
    stated: Json = {
        "match": {
            "ipVersion": "IPv4",
            "hostname": "host",
            "sip": "10.0.0.1",
            "ssm": "any",
        },
        "action": {
            "natIpVersion": "IPv4",
            "edgeToEdgeEncryption": False,
            "allowConditionalBh": True,
            "edge2CloudRouteAction": {
                "routePolicy": "direct",
                "linkOuterDscpTag": "CS1",
            },
            "nat": {"sourceIp": "192.0.2.1"},
        },
    }
    added = added_qos(scope, stated)
    assert at(added, "match.hostname") == "host"
    assert at(added, "match.sip") == "10.0.0.1"
    assert at(added, "match.ssm") == "any"
    assert at(added, "match.dsm") == "255.255.255.255"
    assert at(added, "action.natIpVersion") == "IPv4"
    assert at(added, "action.edgeToEdgeEncryption") is False
    assert at(added, "action.allowConditionalBh") is True
    assert at(added, "action.edge2CloudRouteAction.routePolicy") == "direct"
    assert at(added, "action.edge2CloudRouteAction.linkOuterDscpTag") == "CS1"
    assert at(added, "action.edge2CloudRouteAction.interface") == "auto"
    assert at(added, "action.nat.sourceIp") == "192.0.2.1"
    assert at(added, "action.nat.destIp") == "no"


@pytest.mark.parametrize("scope", FIREWALL_SCOPES)
def test_a_stated_firewall_value_wins_over_the_template(scope: Scope) -> None:
    added = added_firewall(
        scope,
        {
            "action": {"allow_or_deny": "allow"},
            "match": {"smac": "aa:bb:cc:dd:ee:ff"},
            "comments": None,
            "loggingEnabled": True,
        },
    )
    assert at(added, "match.smac") == "aa:bb:cc:dd:ee:ff"
    assert at(added, "loggingEnabled") is True
    assert at(added, "comments") is None
    assert at(added, "hostedLoggingEnabled") is ABSENT
    assert at(added, "syslogForwardingEnabled") is ABSENT


@pytest.mark.parametrize("scope", QOS_SCOPES)
def test_a_business_policy_rule_added_with_sla_null_sends_no_sla(scope: Scope) -> None:
    added = added_qos(scope, {"action": {"sla": None}})
    assert at(added, "action.sla") is ABSENT
    assert at(added, "action.QoS.type") == "transactional"


@pytest.mark.parametrize("scope", FIREWALL_SCOPES)
def test_a_firewall_rule_added_with_an_optional_field_null_sends_that_null(
    scope: Scope,
) -> None:
    added = added_firewall(
        scope, {**STATED_FIREWALL, "comments": None, "securityServiceGroup": None}
    )
    assert at(added, "comments") is None
    assert at(added, "securityServiceGroup") is None
    assert at(added, "match.dport_low") == 22


@pytest.mark.parametrize("scope", FIREWALL_SCOPES)
def test_a_firewall_key_the_document_states_removed_is_not_filled_from_the_template(
    scope: Scope,
) -> None:
    place = firewall_place()
    assert isinstance(place.node, Object)
    removed = frozenset(
        field_place(place, found).path
        for key in ("comments", "securityServiceGroup")
        if (found := place.node.by_key(key)) is not None
    )
    assert len(removed) == 2
    value: dict[str, Json] = {"name": "block", "match": {"ipVersion": "IPv4"}}
    filled = templated(place, scope, value, removed)
    assert "comments" not in filled
    assert "securityServiceGroup" not in filled
    assert at(filled, "match.sip") == "any"
    assert at(templated(place, scope, value), "comments") is None


def test_a_python_name_is_the_same_key_as_its_wire_name() -> None:
    stated: Json = {
        "match": {"application_id": 7},
        "action": {"QoS": {"rx_scheduler": {"priority": "high"}}},
    }
    added = added_qos(EDGE_QOS, stated)
    assert at(added, "match.appid") == 7
    assert at(added, "match.application_id") is ABSENT
    assert at(added, "action.QoS.rxScheduler.priority") == "high"
    assert at(added, "action.QoS.rx_scheduler") is ABSENT


@pytest.mark.parametrize("scope", QOS_SCOPES)
def test_no_action_level_route_policy_is_sent_on_an_added_rule(scope: Scope) -> None:
    added = added_qos(scope)
    assert at(added, "action.routePolicy") is ABSENT
    assert at(template_of(qos_place(), scope), "action.routePolicy") is ABSENT


@pytest.mark.parametrize("scope", QOS_SCOPES)
def test_a_rule_logical_id_is_never_written_into_an_added_rule(
    scope: Scope, monkeypatch: pytest.MonkeyPatch
) -> None:
    held = template_files.loaded("qos/templates/business_policy_rule.json")
    with_id = Template(
        {**copy_json(held.rule), "ruleLogicalId": "from-the-template"},
        held.switch,
        held.drops,
    )
    monkeypatch.setattr(templates, "loaded", lambda _file: with_id)
    assert "ruleLogicalId" not in added_qos(scope)


@pytest.mark.parametrize("scope", QOS_SCOPES)
def test_an_existing_rule_merged_into_gains_nothing_from_the_template(
    scope: Scope,
) -> None:
    stored = qos(rule("Web"))
    document = nest(RULES, {"Web": {"match": {"dscp": 9}}})
    value = read_document(QOS, document, stored, ctx=Context(scope)).value
    assert rules_of(value) == [
        {**rule("Web"), "match": {"dscp": 9}},
    ]


@pytest.mark.parametrize("scope", FIREWALL_SCOPES)
def test_an_existing_firewall_rule_merged_into_gains_nothing_from_the_template(
    scope: Scope,
) -> None:
    stored: Json = {
        "segments": [
            {
                "segment": SEGMENT,
                "outbound": [
                    {"name": "a", "match": {}, "action": {"allow_or_deny": "allow"}}
                ],
            }
        ]
    }
    document = nest(OUTBOUND, {"a": {"action": {"allow_or_deny": "deny"}}})
    value = read_document(FIREWALL, document, stored, ctx=Context(scope)).value
    assert outbound_of(value) == [
        {"name": "a", "match": {}, "action": {"allow_or_deny": "deny"}}
    ]


@pytest.mark.parametrize("scope", QOS_SCOPES)
def test_the_second_run_of_an_add_plans_nothing(scope: Scope) -> None:
    document = nest(RULES, {"Voice": STATED_QOS})
    first = read_document(QOS, document, qos(), ctx=Context(scope)).value
    second = read_document(QOS, document, first, ctx=Context(scope)).value
    assert diff(QOS, first, second, scope) == ()


@pytest.mark.parametrize("scope", FIREWALL_SCOPES)
def test_the_second_run_of_a_firewall_add_plans_nothing(scope: Scope) -> None:
    document = nest(OUTBOUND, {"block": STATED_FIREWALL})
    ctx = Context(scope)
    first = read_document(FIREWALL, document, STORED_FIREWALL, ctx=ctx).value
    second = read_document(FIREWALL, document, first, ctx=ctx).value
    assert diff(FIREWALL, first, second, scope) == ()


@pytest.mark.parametrize(
    ("family", "gone", "kept"),
    [
        ("IPv4", ("sipV6", "dipV6"), ("sip", "dip")),
        ("IPv6", ("sip", "dip"), ("sipV6", "dipV6")),
        ("IPv4v6", (), ("sip", "dip", "sipV6", "dipV6")),
    ],
)
def test_a_firewall_rule_holds_only_the_address_keys_of_its_family(
    family: str, gone: tuple[str, ...], kept: tuple[str, ...]
) -> None:
    stated: dict[str, Json] = {**STATED_FIREWALL, "match": {"ipVersion": family}}
    added = added_firewall(EDGE_FW, stated)
    assert [key for key in gone if at(added, f"match.{key}") is not ABSENT] == []
    assert [key for key in kept if at(added, f"match.{key}") is ABSENT] == []


def test_a_business_policy_rule_of_one_family_loses_the_other_familys_keys() -> None:
    v4 = added_qos(EDGE_QOS, {"match": {"ipVersion": "IPv4"}, "action": {"QoS": {}}})
    v6 = added_qos(EDGE_QOS, {"match": {"ipVersion": "IPv6"}, "action": {"QoS": {}}})
    v4_gone = ("sipV6", "dipV6", "sip_prenat_enabledV6", "dip_prenat_enabledV6")
    v6_gone = ("sip", "dip", "sip_prenat_enabled", "dip_prenat_enabled")
    assert [k for k in v4_gone if at(v4, f"match.{k}") is not ABSENT] == []
    assert [k for k in v6_gone if at(v6, f"match.{k}") is not ABSENT] == []


V6_MASK = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
V4_MASK = "255.255.255.255"


@pytest.mark.parametrize(
    "file",
    [
        "firewall/templates/outbound_rule.json",
        "qos/templates/business_policy_rule.json",
    ],
)
def test_a_variant_sets_values_loaded_from_its_template(file: str) -> None:
    sets = template_files.loaded(file).sets
    assert sets["IPv6"] == ((("match", "ssm"), V6_MASK), (("match", "dsm"), V6_MASK))
    assert "IPv4" not in sets


@pytest.mark.parametrize(
    ("family", "mask"), [("IPv4", V4_MASK), ("IPv6", V6_MASK), ("IPv4v6", V4_MASK)]
)
def test_an_added_rule_takes_the_masks_of_its_family(family: str, mask: str) -> None:
    firewall: dict[str, Json] = {**STATED_FIREWALL, "match": {"ipVersion": family}}
    policy: dict[str, Json] = {"match": {"ipVersion": family}, "action": {"QoS": {}}}
    for added in (added_firewall(EDGE_FW, firewall), added_qos(EDGE_QOS, policy)):
        assert (at(added, "match.ssm"), at(added, "match.dsm")) == (mask, mask)


def test_a_stated_mask_wins_over_the_variants_value() -> None:
    stated: dict[str, Json] = {
        **STATED_FIREWALL,
        "match": {"ipVersion": "IPv6", "ssm": "ffff:ffff::"},
    }
    added = added_firewall(EDGE_FW, stated)
    assert (at(added, "match.ssm"), at(added, "match.dsm")) == ("ffff:ffff::", V6_MASK)


def test_a_stated_address_of_the_other_family_is_refused() -> None:
    stated: dict[str, Json] = {
        **STATED_FIREWALL,
        "match": {"ipVersion": "IPv6", "sip": "x"},
    }
    with pytest.raises(DocumentError) as raised:
        _ = added_firewall(EDGE_FW, stated)
    assert (raised.value.rule, raised.value.path.steps[-1]) == (
        "other_family",
        FieldStep("sip"),
    )


@pytest.mark.parametrize(
    ("place", "scope"),
    [
        (qos_place(), Scope(layer="profile", module=None)),
        (qos_place(), Scope()),
        (qos_place(), Scope(layer="edge", module="firewall")),
        (firewall_place(), Scope(layer="edge", module="QOS")),
    ],
)
def test_no_template_is_given_where_the_module_does_not_declare_one(
    place: Place, scope: Scope
) -> None:
    assert template_for(place, scope) is ABSENT


def test_no_template_is_given_for_another_list_of_the_module() -> None:
    segments = field_place(root_place(QOS), QOS.field("segments"))
    segment = item_place(segments, AtStep(0))
    assert isinstance(segment.node, Object)
    defaults = field_place(segment, segment.node.field("defaults"))
    assert template_for(item_place(defaults, AtStep(0)), PROFILE_QOS) is ABSENT
    assert template_for(defaults, PROFILE_QOS) is ABSENT
    assert template_for(segment, PROFILE_QOS) is ABSENT


def test_a_value_with_no_declared_place_is_returned_as_it_is() -> None:
    value: dict[str, Json] = {"name": "x"}
    segments = field_place(root_place(QOS), QOS.field("segments"))
    assert templated(item_place(segments, AtStep(0)), PROFILE_QOS, value) is value


def test_the_template_given_is_a_copy() -> None:
    first = template_of(qos_place(), PROFILE_QOS)
    first["name"] = "changed"
    assert "name" not in template_of(qos_place(), PROFILE_QOS)


@pytest.mark.parametrize("row", TABLE, ids=lambda row: row.file)
def test_every_declared_row_names_a_list_of_its_module_and_a_data_file(
    row: template_files.Declared,
) -> None:
    pattern = templates.pattern(row.module, row.place)
    assert pattern.steps[-1] == FieldStep(row.place.rsplit(".", 1)[-1])
    assert is_dict(template_files.loaded(row.file).rule)


def declared_item(row: template_files.Declared) -> Place:
    place = root_place(schema_of(MODULE_ROOTS[row.module]))
    for text in row.place.split("."):
        name = text.removesuffix("[*]")
        assert isinstance(place.node, Object)
        found = place.node.by_key(name)
        assert found is not None
        place = field_place(place, found)
        if text != name:
            place = item_place(place, AtStep(0))
    return item_place(place, AtStep(0))


def _unknown_keys(obj: Object, rule: Json, prefix: str = "") -> list[str]:
    assert is_dict(rule)
    found: list[str] = []
    for key, value in rule.items():
        field = obj.by_key(key)
        if field is None:
            found.append(f"{prefix}{key}")
        elif is_dict(value):
            objects = [n for n in (field.node,) if isinstance(n, Object)]
            if objects:
                found.extend(_unknown_keys(objects[0], value, f"{prefix}{key}."))
    return found


@pytest.mark.parametrize("row", TABLE, ids=lambda row: row.file)
def test_every_template_key_is_a_field_of_the_rule(
    row: template_files.Declared,
) -> None:
    item = declared_item(row).node
    assert isinstance(item, Object)
    assert _unknown_keys(item, template_files.loaded(row.file).rule) == []


@pytest.mark.parametrize("row", TABLE, ids=lambda row: row.file)
def test_a_template_holds_no_name_id_or_address_of_a_real_system(
    row: template_files.Declared,
) -> None:
    text = files(template_files.PACKAGE).joinpath(row.file).read_text()
    uuid = (
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    )
    assert re.search(uuid, text) is None
    addresses = re.findall(r"\d+\.\d+\.\d+\.\d+", text)
    assert set(addresses) <= {"255.255.255.255"}
    assert "name" not in template_files.loaded(row.file).rule
    assert "ruleLogicalId" not in template_files.loaded(row.file).rule


def test_the_variants_of_a_template_name_keys_the_template_holds() -> None:
    for row in TABLE:
        loaded = template_files.loaded(row.file)
        for paths in loaded.drops.values():
            for steps in paths:
                assert at(loaded.rule, ".".join(steps)) is not ABSENT
        for puts in loaded.sets.values():
            for steps, _ in puts:
                assert at(loaded.rule, ".".join(steps)) is not ABSENT
        if loaded.switch:
            assert at(loaded.rule, ".".join(loaded.switch)) is not ABSENT


def test_the_list_of_added_rules_keeps_its_order_and_each_one_is_complete() -> None:
    document = nest(
        RULES, {"A": {"_op": "add", **STATED_QOS}, "B": {"_op": "add", **STATED_QOS}}
    )
    value = read_document(
        QOS, document, qos(rule("Web")), ctx=Context(PROFILE_QOS)
    ).value
    rules = rules_of(value)
    assert [r["name"] for r in rules if is_dict(r)] == ["Web", "A", "B"]
    assert rules[1] == built_rule({"name": "A", **STATED_QOS})
    assert rules[2] == built_rule({"name": "B", **STATED_QOS})


def test_a_fixed_key_without_a_reset_value_is_refused_at_load() -> None:
    change = template_files.FamilyChange({}, {"IPv4v6": ((("match", "dscp"), 0),)})
    fixed = template_files.Fixed({"IPv4v6": (("action", "nat"),)}, "why", "instead")
    with pytest.raises(ValueError, match=r"action\.nat"):
        template_files.refuse_unreset("rule.json", change, (fixed,))
