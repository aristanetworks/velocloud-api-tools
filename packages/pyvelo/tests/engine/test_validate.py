from collections.abc import Iterator, Mapping
from typing import Annotated, Any, Final, cast

import pytest
from hub_helpers import HUB_A, HUB_B, Hub, ds_with_vpn, hub_entry
from pydantic import MISSING, Field
from pyvelo.client.models.configuration.device_settings import DeviceSegment
from pyvelo.client.models.configuration.profile_segments import (
    insert_defaults,
    repaired_entry,
)
from pyvelo.core.base import VcoModel
from pyvelo.core.fields import KeyField
from pyvelo.engine import validate
from pyvelo.engine.annotations import Check, FixedList
from pyvelo.engine.configuration import judge_save
from pyvelo.engine.contracts import plan_row
from pyvelo.engine.document import read_document
from pyvelo.engine.findings import Finding
from pyvelo.engine.json import ABSENT, Json, copy_json, is_dict, is_list
from pyvelo.engine.paths import EntryStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import Context, DocumentError
from pyvelo.engine.repairs import stored_repairs
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.segments import template_entry
from pyvelo.engine.validate import (
    Violation,
    _Collect,  # pyright: ignore[reportPrivateUsage] (the walk's modes are the unit)
    _path,  # pyright: ignore[reportPrivateUsage] (counted to show passing data builds none)
    _walked,  # pyright: ignore[reportPrivateUsage] (the walk's modes are the unit)
    fixed_repeats,
    judge,
    provided,
    violations,
)
from segment_helpers import (
    GLOBAL,
    GUEST,
    Segment,
    descriptor,
    ds_entry,
    qos_entry,
    qos_rule,
    segments,
)
from timing import fastest

DS: Final = schema_of(MODULE_ROOTS["deviceSettings"])
QOS: Final = schema_of(MODULE_ROOTS["QOS"])
PROFILE_DS: Final = Scope(layer="profile", module="deviceSettings")
EDGE_DS: Final = Scope(layer="edge", module="deviceSettings")
PROFILE_QOS: Final = Scope(layer="profile", module="QOS")
UNIT: Final = Path((FieldStep("profile"),))
DEFAULT_NAMES: Final = (
    "Default-Internet-UDP",
    "Default-Internet-Other",
    "Default-Any-UDP",
    "Default-Any-Other",
)


def vpn_path(segment: Segment = GLOBAL) -> Path:
    return Path((FieldStep("segments"), ItemStep(segment[1]), FieldStep("vpn")))


def segments_of(*entries: dict[str, Any]) -> Json:
    return {"segments": list(entries)}


def rules_of(names: tuple[str, ...]) -> list[Json]:
    by_name = {rule["name"]: rule for rule in defaults_template()}
    return [copy_json(by_name[name]) for name in names]


def renamed(name: str, **changed: Json) -> Json:
    rule = defaults_template()[0]
    return {**rule, "name": name, **changed}


def defaults_template() -> list[dict[str, Json]]:
    entry = template_entry("QOS", descriptor(GLOBAL))
    assert is_dict(entry)
    held = entry["defaults"]
    assert is_list(held)
    return [rule for rule in held if is_dict(rule)]


def defaults_of(payload: Json) -> list[dict[str, Json]]:
    assert is_dict(payload)
    segments = payload["segments"]
    assert is_list(segments)
    segment = segments[0]
    assert is_dict(segment)
    held = segment["defaults"]
    assert is_list(held)
    return [rule for rule in held if is_dict(rule)]


def qos_segment(
    segment: Segment, defaults: list[Json] | None, *rules: Json
) -> dict[str, Json]:
    entry: dict[str, Json] = {"segment": descriptor(segment), "rules": list(rules)}
    if defaults is not None:
        entry["defaults"] = defaults
    return entry


def defaults_path(segment: Segment = GLOBAL) -> Path:
    return Path((FieldStep("segments"), ItemStep(segment[1]), FieldStep("defaults")))


def backhaul_rule(name: str, hub: Hub) -> Json:
    return {
        "name": name,
        "match": {},
        "action": {
            "routeType": "edge2Cloud",
            "edge2CloudRouteAction": {
                "routePolicy": "gateway",
                "routeCfg": {
                    "backhaulEdges": [
                        {"type": hub.type_, "edgeLogicalId": hub.logical_id}
                    ]
                },
            },
        },
    }


def test_a_violation_as_read_is_a_warning_and_a_new_one_a_refusal() -> None:
    kept = Violation(vpn_path(), "hub_repeated")
    other_data = Violation(
        vpn_path(), "reference_unknown", {"set": "segment", "value": 9}
    )
    as_read = Violation(vpn_path(), "reference_unknown", {"set": "segment", "value": 8})
    moved = Violation(vpn_path(GUEST), "hub_repeated")

    found = judge(UNIT, [kept, as_read], [kept, other_data, moved, as_read])

    assert found == (
        Finding(UNIT, vpn_path(), "hub_repeated", "warning"),
        Finding(
            UNIT,
            vpn_path(),
            "reference_unknown",
            "refusal",
            {"set": "segment", "value": 9},
        ),
        Finding(UNIT, vpn_path(GUEST), "hub_repeated", "refusal"),
        Finding(
            UNIT,
            vpn_path(),
            "reference_unknown",
            "warning",
            {"set": "segment", "value": 8},
        ),
    )


def test_stored_data_that_breaks_a_rule_is_only_warned() -> None:
    stored = segments_of(ds_with_vpn(GLOBAL, hubs=(HUB_A, HUB_A)))
    before = violations(DS, stored, PROFILE_DS, stored=ABSENT)

    found = judge(UNIT, before, violations(DS, stored, PROFILE_DS, stored=ABSENT))

    assert [(f.rule, f.severity) for f in found] == [("hub_repeated", "warning")]


def test_a_reference_to_nothing_is_found() -> None:
    data: dict[str, Json] = {
        "segments": [{"segment": descriptor(GLOBAL)}],
        "lan": {"networks": [{"name": "Corp", "vlanId": 1, "segmentId": 7}]},
        "loopbackInterfaces": {"lo1": {"cidrIp": "10.0.0.1", "segmentId": 0}},
    }

    assert violations(DS, data, EDGE_DS, stored=ABSENT) == (
        Violation(
            Path(
                (
                    FieldStep("lan"),
                    FieldStep("networks"),
                    ItemStep(1),
                    FieldStep("segmentId"),
                )
            ),
            "reference_unknown",
            {"set": "segment", "value": 7},
        ),
    )


def test_a_value_the_reference_says_names_nothing_is_no_violation() -> None:
    data: dict[str, Json] = {
        "segments": [ds_entry(GLOBAL)],
        "routedInterfaces": [{"name": "GE1", "segmentId": -1}],
    }

    assert violations(DS, data, PROFILE_DS, stored=ABSENT) == ()


def test_a_backhaul_hub_of_a_rule_is_looked_up_in_its_segment() -> None:
    ds = segments_of(
        ds_with_vpn(GLOBAL, hubs=(HUB_A,), backhaul=(HUB_A,)),
        ds_with_vpn(GUEST, hubs=(HUB_B,), backhaul=(HUB_B,)),
    )
    qos = segments_of(
        qos_segment(GLOBAL, None, backhaul_rule("Via-A", HUB_A)),
        qos_segment(GUEST, None, backhaul_rule("Via-A", HUB_A)),
    )
    sets = provided(DS, ds, PROFILE_DS)

    (found,) = violations(
        QOS, qos, Scope(layer="edge", module="QOS"), sets, stored=ABSENT
    )

    assert found.rule == "reference_unknown"
    assert found.data == {"set": "backhaul_hub", "value": HUB_A.logical_id}
    assert found.path.steps[:2] == (FieldStep("segments"), ItemStep(GUEST[1]))


def test_an_edge_network_naming_a_profile_segment_is_valid() -> None:
    profile = segments_of(ds_entry(GLOBAL), ds_entry(GUEST))
    edge: dict[str, Json] = {
        "segments": [{"segment": descriptor(GLOBAL)}],
        "lan": {"networks": [{"name": "Guest", "vlanId": 2, "segmentId": GUEST[0]}]},
    }

    alone = violations(DS, edge, EDGE_DS, stored=ABSENT)
    composed = violations(
        DS, edge, EDGE_DS, provided(DS, profile, PROFILE_DS), stored=ABSENT
    )

    assert [v.rule for v in alone] == ["reference_unknown"]
    assert composed == ()


STORED_DEFAULTS: Final = segments_of(qos_segment(GLOBAL, rules_of(DEFAULT_NAMES)))


def fixed_violations(after: Json) -> tuple[Violation, ...]:
    return violations(QOS, after, PROFILE_QOS, stored=STORED_DEFAULTS)


def test_unchanged_defaults_break_no_rule() -> None:
    assert fixed_violations(STORED_DEFAULTS) == ()


class _Numbered(VcoModel):
    number: int | MISSING = MISSING
    note: str = ""


class _Fixed(VcoModel):
    items: Annotated[
        list[_Numbered], KeyField("number"), FixedList(editable=("note",))
    ] = Field(default_factory=list)


def test_an_unkeyed_item_and_an_item_keyed_by_its_index_are_not_repeats() -> None:
    data: Json = {
        "items": [{"number": 0}, {"number": 1}, {"number": 2}, {}, {"number": 3}]
    }
    assert fixed_repeats(schema_of(_Fixed), data, Scope(layer="profile")) == ()


def test_an_unkeyed_item_replaced_by_one_keyed_by_its_index_is_removed_and_added() -> (
    None
):
    root, scope = schema_of(_Fixed), Scope(layer="profile")
    stored: Json = {"items": [{"note": n} for n in "abcd"]}
    after: Json = {
        "items": [{"note": "a"}, {"note": "b"}, {"note": "c"}, {"number": 3}]
    }
    items = Path((FieldStep("items"),))
    assert violations(root, after, scope, stored=stored) == (
        Violation(items, "fixed_list_item_added", {"key": 3}),
        Violation(items, "fixed_list_item_removed", {"key": 3}),
    )


def test_a_fixed_list_item_added_is_found() -> None:
    extra = renamed("Mine", match={"dport_low": 1})
    data = segments_of(qos_segment(GLOBAL, [*rules_of(DEFAULT_NAMES), extra]))

    assert fixed_violations(data) == (
        Violation(defaults_path(), "fixed_list_item_added", {"key": "Mine"}),
    )


def test_a_fixed_list_item_removed_is_found() -> None:
    data = segments_of(qos_segment(GLOBAL, rules_of(DEFAULT_NAMES[1:])))

    assert fixed_violations(data) == (
        Violation(
            defaults_path(), "fixed_list_item_removed", {"key": DEFAULT_NAMES[0]}
        ),
    )


def test_a_fixed_list_moved_is_found() -> None:
    swapped = (DEFAULT_NAMES[1], DEFAULT_NAMES[0], *DEFAULT_NAMES[2:])
    data = segments_of(qos_segment(GLOBAL, rules_of(swapped)))

    assert fixed_violations(data) == (Violation(defaults_path(), "fixed_list_order"),)


def with_first_default(**changed: Json) -> Json:
    first, *rest = rules_of(DEFAULT_NAMES)
    assert is_dict(first)
    return segments_of(qos_segment(GLOBAL, [{**first, **changed}, *rest]))


def test_changing_a_defaults_match_is_refused() -> None:
    after = with_first_default(match={"dport_low": 53})
    before = violations(QOS, STORED_DEFAULTS, PROFILE_QOS, stored=STORED_DEFAULTS)

    (finding,) = judge(UNIT, before, fixed_violations(after))

    assert (finding.rule, finding.severity, finding.path) == (
        "fixed_list_item_changed",
        "refusal",
        defaults_path(),
    )
    assert finding.data == {"key": DEFAULT_NAMES[0], "field": "match"}


def test_a_repeated_default_is_refused() -> None:
    first, *_ = rules_of(DEFAULT_NAMES)
    data = segments_of(qos_segment(GLOBAL, [*rules_of(DEFAULT_NAMES), first]))

    assert fixed_violations(data) == (
        Violation(defaults_path(), "fixed_list_item_added", {"key": DEFAULT_NAMES[0]}),
    )


def test_a_repeat_the_stored_list_already_has_is_no_violation() -> None:
    first, *_ = rules_of(DEFAULT_NAMES)
    repeated = segments_of(qos_segment(GLOBAL, [*rules_of(DEFAULT_NAMES), first]))

    assert violations(QOS, repeated, PROFILE_QOS, stored=repeated) == ()


def test_a_defaults_list_written_where_none_was_stored_is_checked() -> None:
    stored = segments_of(qos_segment(GLOBAL, None))
    template = segments_of(qos_segment(GLOBAL, rules_of(DEFAULT_NAMES)))
    short = segments_of(qos_segment(GLOBAL, rules_of(DEFAULT_NAMES[1:])))

    assert violations(QOS, template, PROFILE_QOS, stored=stored) == ()
    assert violations(QOS, short, PROFILE_QOS, stored=stored) == (
        Violation(
            defaults_path(), "fixed_list_item_removed", {"key": DEFAULT_NAMES[0]}
        ),
    )


def test_changing_a_defaults_action_is_allowed() -> None:
    assert fixed_violations(with_first_default(action={"routeType": "edge2Any"})) == ()


def test_a_fixed_list_the_stored_data_lacks_is_not_checked() -> None:
    data = segments_of(qos_segment(GLOBAL, rules_of(DEFAULT_NAMES)))

    assert violations(QOS, data, PROFILE_QOS, stored=ABSENT) == ()
    assert violations(QOS, data, PROFILE_QOS, stored=segments_of()) == ()


def test_a_fixed_list_gone_loses_each_item() -> None:
    data = segments_of(qos_segment(GLOBAL, None))

    assert [v.data for v in fixed_violations(data)] == [
        {"key": name} for name in sorted(DEFAULT_NAMES)
    ]


def test_a_segment_with_no_defaults_list_is_not_checked() -> None:
    data = segments_of(qos_segment(GLOBAL, None))

    assert violations(QOS, data, Scope(layer="edge", module="QOS"), stored=ABSENT) == ()
    assert violations(QOS, data, PROFILE_QOS, stored=ABSENT) == ()


def hub_rules(entry: dict[str, Any]) -> list[str]:
    return [
        v.rule for v in violations(DS, segments_of(entry), PROFILE_DS, stored=ABSENT)
    ]


def test_a_hub_list_needs_its_flag() -> None:
    added_while_off = ds_with_vpn(GLOBAL, hubs=(HUB_A,), hub_list_enabled=False)
    on_and_empty = ds_with_vpn(GLOBAL, hub_list_enabled=True)

    assert violations(DS, segments_of(added_while_off), PROFILE_DS, stored=ABSENT) == (
        Violation(
            vpn_path(),
            "hub_list_needs_flag",
            {"list": "hub", "type": "edgeHub", "hubs": [HUB_A.logical_id]},
        ),
    )
    assert hub_rules(on_and_empty) == ["hub_flag_needs_list"]


def test_no_hub_is_repeated() -> None:
    assert hub_rules(ds_with_vpn(GLOBAL, hubs=(HUB_A, HUB_A))) == ["hub_repeated"]


def test_a_bridge_needs_a_hub_when_edges_meet_through_hubs() -> None:
    no_bridge = ds_with_vpn(
        GLOBAL, hubs=(HUB_A,), edge_to_edge=True, cloud_gateway=False
    )
    bridged = ds_with_vpn(
        GLOBAL, hubs=(HUB_A,), bridges=(HUB_A,), edge_to_edge=True, cloud_gateway=False
    )

    assert hub_rules(no_bridge) == ["bridge_needs_hub"]
    assert hub_rules(bridged) == []


def test_a_backhaul_or_bridge_hub_is_on_the_hub_list() -> None:
    backhaul = ds_with_vpn(GLOBAL, hubs=(HUB_A,), backhaul=(HUB_B,))
    bridge = ds_with_vpn(GLOBAL, hubs=(HUB_A,), bridges=(HUB_B,))

    assert hub_rules(backhaul) == ["hub_not_on_hub_list"]
    assert hub_rules(bridge) == ["hub_not_on_hub_list"]


def test_hubs_need_the_vpn_on() -> None:
    off = ds_with_vpn(GLOBAL, enabled=False, hubs=(HUB_A,))

    assert hub_rules(off) == ["hubs_need_vpn"]


def test_a_hub_added_to_a_segment_already_breaking_a_rule_is_refused() -> None:
    stored = segments_of(ds_with_vpn(GLOBAL, enabled=False, hubs=(HUB_A,)))
    added = segments_of(ds_with_vpn(GLOBAL, enabled=False, hubs=(HUB_A, HUB_B)))
    before = violations(DS, stored, PROFILE_DS, stored=ABSENT)

    as_read = judge(UNIT, before, violations(DS, stored, PROFILE_DS, stored=ABSENT))
    found = judge(UNIT, before, violations(DS, added, PROFILE_DS, stored=ABSENT))

    assert [(f.rule, f.severity) for f in as_read] == [("hubs_need_vpn", "warning")]
    assert [(f.rule, f.severity, f.data) for f in found] == [
        (
            "hubs_need_vpn",
            "warning",
            {"list": "hub", "type": "edgeHub", "hubs": [HUB_A.logical_id]},
        ),
        (
            "hubs_need_vpn",
            "refusal",
            {"list": "hub", "type": "edgeHub", "hubs": [HUB_B.logical_id]},
        ),
    ]


def test_a_hub_retyped_in_a_segment_already_breaking_a_rule_is_refused() -> None:
    stored = segments_of(ds_with_vpn(GLOBAL, enabled=False, hubs=(HUB_A,)))
    retyped = ds_with_vpn(GLOBAL, enabled=False, hubs=(HUB_A,))
    retyped["vpn"]["edgeToEdgeHub"]["vpnHubs"][0]["type"] = "edgeHubCluster"

    found = judge(
        UNIT,
        violations(DS, stored, PROFILE_DS, stored=ABSENT),
        violations(DS, segments_of(retyped), PROFILE_DS, stored=ABSENT),
    )

    assert [(f.rule, f.severity, f.data) for f in found] == [
        (
            "hubs_need_vpn",
            "refusal",
            {"list": "hub", "type": "edgeHubCluster", "hubs": [HUB_A.logical_id]},
        )
    ]


def test_a_hub_removed_from_a_segment_already_breaking_a_rule_is_a_warning() -> None:
    stored = segments_of(ds_with_vpn(GLOBAL, enabled=False, hubs=(HUB_A, HUB_B)))
    fewer = segments_of(ds_with_vpn(GLOBAL, enabled=False, hubs=(HUB_A,)))

    found = judge(
        UNIT,
        violations(DS, stored, PROFILE_DS, stored=ABSENT),
        violations(DS, fewer, PROFILE_DS, stored=ABSENT),
    )

    assert [f.severity for f in found] == ["warning"]


def test_a_segment_with_no_vpn_is_not_checked() -> None:
    entry = ds_entry(GLOBAL)
    del entry["vpn"]

    assert hub_rules(entry) == []


OLD_RULES: Final[Mapping[tuple[object, ...], str]] = {
    (1, "filled"): "hub_list_needs_flag",
    (1, "empty"): "hub_flag_needs_list",
    (2,): "hub_repeated",
    (3,): "bridge_needs_hub",
    (4,): "hub_not_on_hub_list",
    (5,): "hubs_need_vpn",
}


def test_the_hub_checks_are_the_old_rules() -> None:
    vpn = schema_of(DeviceSegment).by_wire_or_key["vpn"]
    names = tuple(a.name for a in vpn.annotations if isinstance(a, Check))

    assert names == (
        "hub_list_needs_flag",
        "hub_repeated",
        "bridge_needs_hub",
        "hub_not_on_hub_list",
        "hubs_need_vpn",
    )
    assert set(OLD_RULES.values()) == {*names, "hub_flag_needs_list"}


def test_missing_defaults_are_a_repair() -> None:
    held = segments_of(
        qos_segment(GLOBAL, rules_of((DEFAULT_NAMES[1], DEFAULT_NAMES[3])))
    )

    (repair,) = stored_repairs(QOS, held, PROFILE_QOS)
    plan = plan_row("QOS", held, repair.fix, Context(PROFILE_QOS))

    assert (repair.kind, repair.path) == ("defaults_missing", defaults_path())
    assert repair.reason == {"missing": [DEFAULT_NAMES[0], DEFAULT_NAMES[2]]}
    assert plan.changed
    assert violations(QOS, plan.payload, PROFILE_QOS, stored=plan.payload) == ()
    assert stored_repairs(QOS, plan.payload, PROFILE_QOS) == ()


def test_missing_defaults_take_the_segments_conditional_backhaul() -> None:
    held = segments_of(qos_segment(GLOBAL, rules_of(DEFAULT_NAMES[1:])))

    (repair,) = stored_repairs(
        QOS, held, PROFILE_QOS, conditional_backhaul={GLOBAL[0]: True}
    )
    plan = plan_row("QOS", held, repair.fix, Context(PROFILE_QOS))
    first = defaults_of(plan.payload)[0]
    action = first["action"]

    assert first["name"] == DEFAULT_NAMES[0]
    assert is_dict(action)
    assert action["allowConditionalBh"] is True


def test_defaults_the_template_does_not_know_are_found_and_not_fixed() -> None:
    extra = renamed("Mine", match={"dport_low": 1})
    held = segments_of(qos_segment(GLOBAL, [*rules_of(DEFAULT_NAMES[1:]), extra]))

    (repair,) = stored_repairs(QOS, held, PROFILE_QOS)

    assert repair.kind == "defaults_missing"
    assert repair.fix is None


@pytest.mark.slow
def test_violations_of_a_large_configuration_take_under_a_second() -> None:
    segments = [
        (n, f"Segment-{n}", f"{n:08x}-1111-4111-8111-{n:012x}", 5000 + n)
        for n in range(50)
    ]
    ds = segments_of(
        *(ds_with_vpn(s, hubs=(HUB_A, HUB_B), backhaul=(HUB_A,)) for s in segments)
    )
    rules = [backhaul_rule(f"Rule-{n}", HUB_A) for n in range(1000)]
    qos = segments_of(
        qos_segment(segments[0], rules_of(DEFAULT_NAMES), *rules),
        *(qos_segment(s, rules_of(DEFAULT_NAMES)) for s in segments[1:]),
    )

    def judged() -> tuple[object, ...]:
        sets = provided(DS, ds, PROFILE_DS)
        return (
            *violations(DS, ds, PROFILE_DS, stored=ABSENT),
            *violations(QOS, qos, PROFILE_QOS, sets, stored=ABSENT),
        )

    found, took = fastest(judged)

    assert found == ()
    assert took < 1.0


def test_a_loopback_naming_a_segment_is_found_by_its_entry() -> None:
    data: dict[str, Json] = {
        "segments": [{"segment": descriptor(GLOBAL)}],
        "loopbackInterfaces": {"lo1": {"cidrIp": "10.0.0.1", "segmentId": 3}},
    }

    assert violations(DS, data, EDGE_DS, stored=ABSENT) == (
        Violation(
            Path(
                (
                    FieldStep("loopbackInterfaces"),
                    EntryStep("lo1"),
                    FieldStep("segmentId"),
                )
            ),
            "reference_unknown",
            {"set": "segment", "value": 3},
        ),
    )


def test_a_hub_named_in_another_case_is_the_same_hub() -> None:
    upper = {**hub_entry(HUB_A), "logicalId": HUB_A.logical_id.upper()}
    entry = ds_with_vpn(GLOBAL, hubs=(HUB_A,))
    entry["vpn"]["backHaulEdges"] = [upper]

    assert hub_rules(entry) == []


@pytest.mark.parametrize(
    "held",
    [
        DEFAULT_NAMES[1:],
        DEFAULT_NAMES[:3],
        (DEFAULT_NAMES[0], DEFAULT_NAMES[3]),
        (DEFAULT_NAMES[2],),
        (),
    ],
    ids=str,
)
def test_missing_defaults_are_placed_as_today(held: tuple[str, ...]) -> None:
    items = rules_of(held)
    data = segments_of(qos_segment(GLOBAL, items))
    missing = [n for n in DEFAULT_NAMES if n not in held]

    (repair,) = stored_repairs(QOS, data, PROFILE_QOS)
    payload = plan_row("QOS", data, repair.fix, Context(PROFILE_QOS)).payload
    today = insert_defaults(
        list(items), [repaired_entry(n, conditional_backhaul=None) for n in missing]
    )

    assert defaults_of(payload) == today


def test_violations_needs_the_stored_data_named() -> None:
    with pytest.raises(TypeError):
        _ = violations(QOS, STORED_DEFAULTS, PROFILE_QOS)  # pyright: ignore[reportCallIssue] (the missing keyword is the point)


EDGE_QOS: Final = Scope(layer="edge", module="QOS")


def _hub_save(profile: Mapping[str, Json] | None) -> list[tuple[str, str]]:
    stored = {"QOS": segments_of(qos_segment(GLOBAL, None))}
    ends = {"QOS": segments_of(qos_segment(GLOBAL, None, backhaul_rule("V", HUB_A)))}
    found = judge_save("edge", stored, ends, profile)
    return [(f.rule, f.severity) for f in found]


def _profile_hubs(*hubs: Hub) -> dict[str, Json]:
    entry = ds_with_vpn(GLOBAL, hubs=hubs, backhaul=hubs) if hubs else ds_entry(GLOBAL)
    return {"deviceSettings": segments_of(entry)}


def test_an_edge_backhaul_hub_its_profile_holds_passes() -> None:
    assert _hub_save(_profile_hubs(HUB_A)) == []


def test_an_edge_backhaul_hub_its_profile_lacks_in_the_segment_is_refused() -> None:
    unknown = [("reference_unknown", "refusal")]
    assert _hub_save(_profile_hubs(HUB_B)) == unknown
    assert _hub_save(_profile_hubs()) == unknown


def test_an_edge_backhaul_hub_without_its_profile_is_not_judged() -> None:
    assert _hub_save(None) == []


def _edge_defaults() -> Json:
    return segments_of(qos_segment(GLOBAL, rules_of(DEFAULT_NAMES[:1])))


def test_edge_qos_defaults_are_not_judged_for_their_layer() -> None:
    stored = _edge_defaults()
    assert violations(QOS, stored, EDGE_QOS, stored=stored) == ()
    ends = segments_of(
        qos_segment(GLOBAL, rules_of(DEFAULT_NAMES[:1]), backhaul_rule("V", HUB_A))
    )
    assert judge_save("edge", {"QOS": stored}, {"QOS": ends}) == ()


def test_an_edge_qos_document_deleting_stored_defaults_is_refused() -> None:
    document: dict[str, Json] = {"segments": {GLOBAL[1]: {"defaults": None}}}
    with pytest.raises(DocumentError) as raised:
        _ = read_document(QOS, document, _edge_defaults(), ctx=Context(EDGE_QOS))
    assert raised.value.rule == "layer"


def _bgp_with_hop(hops: str, *, local_ip: str = "10.1.1.1") -> dict[str, Json]:
    return {
        "deviceSettings": segments_of(
            {
                "segment": descriptor(GLOBAL),
                "bgp": {
                    "enabled": True,
                    "neighbors": [
                        {
                            "neighborIp": "10.0.0.1",
                            "neighborAS": "65001",
                            "localIP": local_ip,
                            "maxHop": hops,
                        }
                    ],
                },
            }
        )
    }


@pytest.mark.parametrize("hops", ["--2", "²", "+2", "9" * 5000])
def test_judge_save_reports_invalid_bgp_max_hop(hops: str) -> None:
    findings = judge_save("profile", _bgp_with_hop("2"), _bgp_with_hop(hops))
    assert [
        (finding.severity, finding.path.steps[-1])
        for finding in findings
        if finding.rule == "invalid_bgp_max_hop"
    ] == [("refusal", FieldStep("maxHop"))]


def test_judge_save_warns_on_unchanged_invalid_bgp_max_hop() -> None:
    findings = judge_save(
        "profile",
        _bgp_with_hop("--2"),
        _bgp_with_hop("--2", local_ip="10.1.1.2"),
    )
    assert [
        finding.severity
        for finding in findings
        if finding.rule == "invalid_bgp_max_hop"
    ] == ["warning"]
    assert all(finding.severity != "refusal" for finding in findings)


@pytest.mark.parametrize(
    ("hops", "expected"),
    [
        (" 02 ", ()),
        ("٢", ()),
        ("-2", ("multihop_with_local_ip",)),
        ("1", ("multihop_with_local_ip",)),
    ],
)
def test_judge_save_preserves_bgp_max_hop_bound(
    hops: str, expected: tuple[str, ...]
) -> None:
    findings = judge_save("profile", _bgp_with_hop("2"), _bgp_with_hop(hops))
    assert (
        tuple(finding.rule for finding in findings if finding.severity == "refusal")
        == expected
    )


def _counted_paths(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    calls = [0]
    original = _path

    def counted(trail: Any) -> Path:
        calls[0] += 1
        return original(trail)

    monkeypatch.setattr(validate, "_path", counted)
    return calls


def test_a_passing_profile_builds_no_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    settings: dict[str, Any] = {"segments": [ds_entry(s) for s in segments(50)]}
    qos: dict[str, Any] = {"segments": [qos_entry(GLOBAL)]}
    qos["segments"][0]["rules"] = [qos_rule(i) for i in range(200)]
    calls = _counted_paths(monkeypatch)
    for module, data in (("deviceSettings", settings), ("QOS", qos)):
        root, scope = schema_of(MODULE_ROOTS[module]), Scope("profile", module)
        assert violations(root, data, scope, stored=ABSENT, whole=False) == ()
    assert calls[0] == 0


BROKEN: Final[Json] = {
    "segments": [
        {
            "segment": descriptor(GLOBAL),
            "bgp": {
                "enabled": True,
                "neighbors": [
                    {
                        "neighborIp": "10.0.0.1",
                        "neighborAS": "65001",
                        "localIP": "10.1.1.1",
                        "maxHop": "--2",
                    }
                ],
            },
        }
    ],
    "models": {"edge510": {"lan": {"interfaces": []}}},
    "loopbackInterfaces": {
        "LO1": {"cidrIp": "10.0.0.1", "segmentId": 0},
        "LO2": {"cidrIp": "10.0.0.1", "segmentId": 0},
    },
}


def test_a_walk_collecting_sets_judges_nothing_and_finds_the_same_sets() -> None:
    scope = Scope("edge", "deviceSettings")
    judged = _walked(DS, BROKEN, scope)
    collected = _walked(DS, BROKEN, scope, collect=_Collect(0))
    assert {v.rule for v in judged.found} == {
        "invalid_bgp_max_hop",
        "wrong_layer",
        "not_unique",
    }
    assert collected.found == []
    assert collected.sets == judged.sets
    assert collected.pending == judged.pending
    assert collected.provided == []
    assert collected.named == {}


def _two_breaks(value: Json) -> Iterator[tuple[str, Mapping[str, Json]]]:
    yield "first_break", {"value": value}
    yield "second_break", {}


class _Judged(VcoModel):
    value: Annotated[
        str,
        Check(
            "two_breaks",
            cast("Any", _two_breaks),
        ),
    ] = ""


def test_a_check_returning_a_generator_reports_every_violation() -> None:
    found = violations(schema_of(_Judged), {"value": "x"}, Scope(), stored=ABSENT)
    at = Path((FieldStep("value"),))
    assert found == (
        Violation(at, "first_break", {"value": "x"}),
        Violation(at, "second_break"),
    )
