import ast
import itertools
import uuid
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, replace
from typing import Any, Final, cast

import pytest
from hypothesis import assume, event, example, given, reject
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.engine import change as change_module
from pyvelo.engine import pairing
from pyvelo.engine.change import Change, three_way
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.contracts import ModuleStep, RowIds, plan_row
from pyvelo.engine.diff import (
    Add,
    Clash,
    Edit,
    EditError,
    Locator,
    Move,
    Remove,
    Replace,
    Set,
    apply,
    apply_checked,
    diff,
    diff_at,
    place_at,
)
from pyvelo.engine.document import (
    Context,
    DocumentError,
    nest,
    plan_edits,
    read_document,
    target,
)
from pyvelo.engine.effective import effective
from pyvelo.engine.facts import Facts, SegmentFact, ServiceFact
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    copy_json,
    is_dict,
)
from pyvelo.engine.normalize import default_of, own_order
from pyvelo.engine.owned import OwnedPlace
from pyvelo.engine.pairing import value_at
from pyvelo.engine.paths import EntryStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Place, Scope
from pyvelo.engine.records import PROFILE_NEEDED
from pyvelo.engine.schema import Object, schema_of
from pyvelo.engine.stated import StatedPlaces, stated
from resets import parse_reset

from .document_names import is_segment_entry, names_of
from .document_support import (
    FIREWALL,
    PROFILE_FW,
    PROFILE_QOS,
    QOS,
    RULES,
    follows_item_take_over,
    qos,
)
from .document_support import rules_of as qos_rules
from .laws import judged
from .strategies import (
    PROPERTY_SETTINGS,
    ThreeWayCase,
    fills_its_layer_defaults,
    follows_section_transition,
    three_way_cases,
)
from .test_names import LOOKUP
from .test_owners import engine_sources
from .test_target_lists import rule

CTX = Context(PROFILE_QOS)
DEVICE = schema_of(DeviceSettingsData)
FW_CTX = Context(PROFILE_FW)
GLOBAL: dict[str, Json] = {"segment": {"segmentId": 0, "name": "Global Segment"}}
OUTBOUND = Path(
    (FieldStep("segments"), ItemStep("Global Segment"), FieldStep("outbound"))
)

NETFLOW_COLLECTOR = "33333333-3333-4333-8333-333333333333"
NETFLOW_DEFAULT: Final[dict[str, Json]] = {
    "enabled": False,
    "version": 10,
    "collectors": [],
    "intervals": {
        "flowStats": 60,
        "flowLinkStats": 60,
        "vrfTable": 300,
        "applicationTable": 300,
        "interfaceTable": 300,
        "linkTable": 300,
        "tunnelStats": 60,
    },
}
NETFLOW_FILTER = "44444444-4444-4444-8444-444444444444"
DNS_SERVICE = "11111111-1111-4111-8111-111111111111"
NETFLOW_REF = "deviceSettings:segment:netflowCollectors"
NETFLOW_FILTER_REF = "deviceSettings:segment:netflowFilters"
DNS_PRIMARY_REF = "deviceSettings:dns:primaryProvider"


def _segment_feature(section: str, body: Json) -> Json:
    return {"segments": {"Global Segment": {section: body}}}


@pytest.mark.parametrize("section", ["netflow", "dns"])
@pytest.mark.parametrize("flag", [ABSENT, False, True])
def test_omitting_a_fully_stated_presence_section_inherits_again(
    section: str, flag: Value
) -> None:
    refs_name, service, object_id, kind = (
        (NETFLOW_REF, NETFLOW_COLLECTOR, 20, "netflowCollector")
        if section == "netflow"
        else (DNS_PRIMARY_REF, DNS_SERVICE, 21, "dns")
    )
    services = {service: ServiceFact(object_id, kind)}
    refs: dict[str, Json] = {
        refs_name: [
            {
                "logicalId": service,
                "enterpriseObjectId": object_id,
                "segmentObjectId": 10,
            }
        ]
    }
    stub: dict[str, Json] = {"ref": DNS_PRIMARY_REF}
    specified: dict[str, Json]
    if section == "netflow":
        services[NETFLOW_FILTER] = ServiceFact(22, "netflowFilter")
        refs[NETFLOW_FILTER_REF] = [
            {
                "logicalId": NETFLOW_FILTER,
                "enterpriseObjectId": 22,
                "segmentObjectId": 10,
            }
        ]
        local: dict[str, Json] = {
            "enabled": True,
            "version": 9,
            "collectors": [
                {
                    "logicalId": service,
                    "name": "Branch",
                    "type": "netflowCollector",
                    "filterList": [
                        {
                            "logicalId": NETFLOW_FILTER,
                            "name": "Filter",
                            "type": "netflowFilter",
                        }
                    ],
                }
            ],
        }
        specified = dict(local)
        inherited: dict[str, Json] = {"enabled": False, "version": 10, "collectors": []}
    else:
        local = {"primaryProvider": stub, "backupProvider": {}, "privateProviders": {}}
        specified = {**local, "primaryProvider": {**stub, "service": service}}
        inherited = {**local, "localDNS": [{"fqdn": "profile.example.invalid"}]}
    if not isinstance(flag, Absent):
        local["override"] = flag
    stored: Json = {"lan": {}, "segments": [{**GLOBAL, section: local}]}
    profile: Json = {"lan": {}, "segments": [{**GLOBAL, section: inherited}]}
    before = _segment_feature(section, specified)
    ctx = Context(Scope("edge", "deviceSettings"), profile=profile)
    facts = Facts(segments={0: SegmentFact(10, "Global Segment")}, services=services)

    plan = plan_row(
        "deviceSettings",
        stored,
        {},
        ctx,
        before=before,
        refs=refs,
        facts=facts,
        ids=RowIds(1, 2),
        send_refs=True,
    )

    assert plan.payload == {"lan": {}, "segments": [GLOBAL]}
    assert plan.refs == {}
    assert {(key.ref, key.segment_id) for key in plan.rows.removed} == {
        (ref, 0) for ref in refs
    }
    seen = effective(DEVICE, plan.payload, profile, "edge840")
    assert seen.value == {"lan": {}, "segments": [{**GLOBAL, section: inherited}]}

    repeated = plan_row("deviceSettings", plan.payload, {}, ctx, before=before)
    assert repeated.payload == plan.payload
    assert not repeated.changed


def test_omitting_netflow_after_saving_an_empty_collector_list_hands_it_back() -> None:
    raw: Json = {"lan": {}, "segments": [GLOBAL]}
    profile_netflow: Json = {
        "collectors": [
            {
                "logicalId": NETFLOW_COLLECTOR,
                "name": "Branch",
                "type": "netflowCollector",
            }
        ]
    }
    profile: Json = {"lan": {}, "segments": [{**GLOBAL, "netflow": profile_netflow}]}
    ctx = Context(Scope("edge", "deviceSettings"), profile=profile)
    before = _segment_feature("netflow", {"collectors": []})

    first = plan_row("deviceSettings", raw, before, ctx)
    assert first.payload == {
        "lan": {},
        "segments": [{**GLOBAL, "netflow": {**NETFLOW_DEFAULT, "override": True}}],
    }

    second = plan_row("deviceSettings", first.payload, {}, ctx, before=before)

    assert second.payload == raw
    assert effective(DEVICE, second.payload, profile, "edge840").value == profile


_EDGE_DIRECT_PROVIDER = "00000000-0000-0000-0000-0000000013a5"
_EDGE_DIRECT_STORED: dict[str, Json] = {
    "segments": [
        {
            **GLOBAL,
            "edgeDirect": {
                "providers": [{"config": {}, "logicalId": _EDGE_DIRECT_PROVIDER}]
            },
        }
    ]
}
_EDGE_DIRECT_BEFORE: Json = {
    "segments": [
        {
            "segment": {"name": "Global Segment", "type_": "REGULAR", "segment_id": 0},
            "edge_direct": {
                "providers": [{"config": {}, "logical_id": _EDGE_DIRECT_PROVIDER}],
                "override": False,
            },
        }
    ]
}
_EDGE_DIRECT_AFTER: Json = {"lan": {"networks": []}}


def test_leaving_out_an_inheriting_edge_section_with_no_profile_is_refused() -> None:
    ctx = Context(Scope("edge", "deviceSettings"), names=LOOKUP)
    with pytest.raises(DocumentError) as raised:
        _ = three_way(
            DEVICE,
            _EDGE_DIRECT_BEFORE,
            _EDGE_DIRECT_AFTER,
            _EDGE_DIRECT_STORED,
            ctx=ctx,
        )
    assert raised.value.rule == "profile_needed"
    assert raised.value.data == {"why": PROFILE_NEEDED}
    assert raised.value.path == Path(
        (FieldStep("segments"), ItemStep("Global Segment"), FieldStep("edgeDirect"))
    )


def test_leaving_out_an_inheriting_edge_section_keeps_what_the_profile_runs() -> None:
    ctx = Context(
        Scope("edge", "deviceSettings"), profile=_EDGE_DIRECT_STORED, names=LOOKUP
    )
    change = three_way(
        DEVICE, _EDGE_DIRECT_BEFORE, _EDGE_DIRECT_AFTER, _EDGE_DIRECT_STORED, ctx=ctx
    )
    assert change.payload == {
        **_EDGE_DIRECT_STORED,
        "lan": {"networks": [], "interfaces": []},
    }


def test_leaving_out_what_an_inheriting_section_lacks_reports_it_stale() -> None:
    profile: Json = {"segments": [{**GLOBAL, "edgeDirect": {"providers": []}}]}
    ctx = Context(Scope("edge", "deviceSettings"), profile=profile, names=LOOKUP)
    plan = plan_row(
        "deviceSettings",
        _EDGE_DIRECT_STORED,
        _EDGE_DIRECT_AFTER,
        ctx,
        before=_EDGE_DIRECT_BEFORE,
    )
    assert plan.payload == {
        **_EDGE_DIRECT_STORED,
        "lan": {"networks": [], "interfaces": []},
    }
    assert all(edit.path.steps[0] == FieldStep("lan") for edit in plan.edits)
    stale = Path(
        (
            FieldStep("segments"),
            ItemStep("Global Segment"),
            FieldStep("edgeDirect"),
            FieldStep("providers"),
            ItemStep(_EDGE_DIRECT_PROVIDER),
        )
    )
    assert [(r.path, r.kind, r.fix) for r in plan.repairs] == [
        (stale, "stale_inherited", None)
    ]


@pytest.mark.parametrize("empty", [{}, []], ids=["objects", "lists"])
def test_omitting_dns_after_stating_empty_providers_hands_it_back(empty: Json) -> None:
    providers: dict[str, Json] = {
        "primaryProvider": empty,
        "backupProvider": empty,
        "privateProviders": empty,
    }
    raw: Json = {"segments": [GLOBAL]}
    ctx = Context(Scope("edge", "deviceSettings"), profile=raw)
    before = _segment_feature("dns", providers)

    first = plan_row("deviceSettings", raw, before, ctx)
    second = plan_row("deviceSettings", first.payload, {}, ctx, before=before)

    assert first.payload == {
        "segments": [{**GLOBAL, "dns": {**providers, "override": True}}]
    }
    assert second.payload == raw


@pytest.mark.parametrize(
    ("body", "held"),
    [
        ({}, {"override": True}),
        ({"collectors": {}}, {"collectors": [], "override": True}),
        (
            {"collectors": []},
            {"collectors": [], "override": True, "futureSetting": {"on": True}},
        ),
    ],
)
def test_omitting_netflow_preserves_a_section_the_before_did_not_own(
    body: Json, held: Json
) -> None:
    raw: Json = {"segments": [{**GLOBAL, "netflow": held}]}
    ctx = Context(Scope("edge", "deviceSettings"))

    plan = plan_row(
        "deviceSettings", raw, {}, ctx, before=_segment_feature("netflow", body)
    )

    assert plan.payload == raw
    assert not plan.changed


def test_omitting_partially_stated_netflow_preserves_an_unowned_collector() -> None:
    collector: Json = {
        "logicalId": NETFLOW_COLLECTOR,
        "name": "Branch",
        "type": "netflowCollector",
    }
    stored: Json = {
        "segments": [
            {
                **GLOBAL,
                "netflow": {"enabled": True, "version": 9, "collectors": [collector]},
            }
        ]
    }
    ctx = Context(Scope("edge", "deviceSettings"))
    before = _segment_feature("netflow", {"version": 9})

    change = three_way(DEVICE, before, {}, stored, ctx=ctx)

    assert change.clashes == ()
    assert change.payload == {
        "segments": [
            {
                **GLOBAL,
                "netflow": {
                    "enabled": True,
                    "version": 10,
                    "override": True,
                    "collectors": [collector],
                },
            }
        ]
    }


def test_netflow_omission_does_not_overwrite_a_concurrently_changed_version() -> None:
    ctx = Context(Scope("edge", "deviceSettings"))
    before = _segment_feature("netflow", {"enabled": False, "version": 9})
    stored: Json = {
        "segments": [{**GLOBAL, "netflow": {"enabled": False, "version": 10}}]
    }

    change = three_way(DEVICE, before, {}, stored, ctx=ctx)

    assert len(change.clashes) == 1
    assert change.payload == stored


def test_an_unrelated_netflow_save_preserves_a_locally_disabled_section() -> None:
    raw: Json = {
        "segments": [{**GLOBAL, "netflow": {"enabled": False, "override": False}}]
    }
    after: Json = {"auto_sim_switchover": {"enabled": True}}
    ctx = Context(Scope("edge", "deviceSettings"))

    change = three_way(DEVICE, {}, after, raw, ctx=ctx)

    assert change.payload == {
        "segments": [{**GLOBAL, "netflow": {"enabled": False, "override": False}}],
        "autoSimSwitchover": {"enabled": True},
    }


def test_explicit_netflow_disable_is_the_edges_own_at_its_default() -> None:
    raw: dict[str, Json] = {
        "lan": {},
        "routedInterfaces": [
            {"name": "GE1", "wanOverlay": "AUTO_DISCOVERED", "override": True}
        ],
        "segments": [GLOBAL],
    }
    collectors: Json = [
        {"logicalId": NETFLOW_COLLECTOR, "name": "Branch", "type": "netflowCollector"}
    ]
    profile: Json = {
        "segments": [{**GLOBAL, "netflow": {"enabled": True, "collectors": collectors}}]
    }
    module = "deviceSettings"
    found = plan_configuration(
        "edge",
        1,
        {module: Unit(module, 2, 5, raw, {})},
        {module: _segment_feature("netflow", {"enabled": False})},
        Facts(
            segments={0: SegmentFact(10, "Global Segment")},
            services={NETFLOW_COLLECTOR: ServiceFact(20, "netflowCollector")},
        ),
        Context(),
        profile={module: profile},
    )

    assert [(f.rule, f.severity, f.names) for f in found.findings] == [
        ("default_replaces_profile", "warning", ("collectors",))
    ]
    ((step,),) = found.rounds
    assert isinstance(step, ModuleStep)
    assert step.data == {
        **raw,
        "segments": [
            {
                **GLOBAL,
                "netflow": {**NETFLOW_DEFAULT, "override": True},
            }
        ],
    }
    ran = effective(DEVICE, step.data, profile, "edge840").value
    assert (
        value_at(
            DEVICE,
            ran,
            Path(
                (
                    FieldStep("segments"),
                    ItemStep("Global Segment"),
                    FieldStep("netflow"),
                )
            ),
            scope=Scope("edge", module),
        )
        == NETFLOW_DEFAULT
    )


def _rules(document: Json) -> Json:
    return nest(RULES, document)


def _applied(document: Json, stored: Json, ctx: Context = CTX) -> Json:
    return target(QOS if ctx is CTX else FIREWALL, document, stored, ctx=ctx)


def _dscp(value: Json, name: str) -> Value:
    found = next(r for r in qos_rules(value) if is_dict(r) and r["name"] == name)
    assert is_dict(found)
    match = found["match"]
    assert is_dict(match)
    return match.get("dscp", ABSENT)


def _names(value: Json) -> list[Json]:
    return [r["name"] for r in qos_rules(value) if is_dict(r)]


def _rule_at(value: Json, name: str) -> dict[str, Any]:
    found = next(r for r in qos_rules(value) if is_dict(r) and r["name"] == name)
    assert is_dict(found)
    return found


def _changed(value: Json, name: str, **match: Json) -> Json:
    changed = copy_json(value)
    _rule_at(changed, name)["match"].update(match)
    return changed


def _qos(
    before: Json | None, after: Json, now: Json, *, enforce: bool = True
) -> Change:
    return three_way(QOS, before, after, now, enforce=enforce, ctx=CTX)


def _fw_rule(name: str, **extra: Json) -> dict[str, Json]:
    return {"name": name, "match": {}, "action": {"allow_or_deny": "allow"}, **extra}


def _allowed() -> dict[str, Json]:
    return {"action": {"allow_or_deny": "allow"}}


def _firewall(*rules: dict[str, Json]) -> Json:
    segment: dict[str, Json] = {**GLOBAL, "outbound": list(rules)}
    return {"segments": [segment]}


def _outbound(document: Json) -> dict[str, Json]:
    return {"segments": {"Global Segment": {"outbound": document}}}


def _fw_names(value: Any) -> list[Any]:
    [segment] = value["segments"]
    return [r["name"] for r in segment["outbound"]]


def test_change_only_drift_at_a_place_both_documents_state_is_reported_and_kept() -> (
    None
):
    before = _rules({"Web": {"match": {"dscp": 10}}, "Mail": {"match": {"dscp": 10}}})
    after = _rules({"Web": {"match": {"dscp": 12}}, "Mail": {"match": {"dscp": 10}}})
    applied = _applied(before, qos(rule("Web"), rule("Mail")))
    now = _changed(applied, "Mail", dscp=20)
    change = _qos(before, after, now, enforce=False)
    sets = [cast("Set", e) for e in (*change.intent, *change.drift)]
    assert [(type(e), e.after) for e in sets[:1]] == [(Set, 12)]
    assert [(e.path.steps[-3], e.before, e.after) for e in sets[1:]] == [
        (ItemStep("Mail"), 10, 20)
    ]
    assert change.clashes == ()
    assert change.reverting == ()
    assert (_dscp(change.payload, "Web"), _dscp(change.payload, "Mail")) == (12, 20)
    assert change.two_way is False


def test_a_field_the_before_stated_and_the_after_leaves_out_takes_its_default() -> None:
    before = _rules({"Web": {"match": {"dscp": 10}}})
    now = _applied(before, qos(rule("Web")))
    change = _qos(before, _rules({"Web": {}}), now)
    assert _dscp(change.payload, "Web") == -1
    assert change.drift == ()


def test_a_field_with_no_default_the_after_leaves_out_is_released() -> None:
    before = _rules({"Web": {"action": {"routePolicy": "auto"}}})
    now = _applied(before, qos(rule("Web")))
    assert _rule_at(now, "Web")["action"]["routePolicy"] == "auto"
    change = _qos(before, _rules({"Web": {}}), now)
    assert change.intent == ()
    assert change.payload == now
    where = RULES.child(ItemStep("Web")).child(FieldStep("action"))
    assert [(n.path, n.rule) for n in change.notes] == [
        (where.child(FieldStep("routePolicy")), "released")
    ]


@pytest.mark.parametrize("service", ["ssh", "snmp"])
def test_dropping_a_required_field_with_no_default_keeps_it(service: str) -> None:
    before: Json = {"services": {service: {"enabled": True}}}
    now = target(FIREWALL, before, _firewall(), ctx=FW_CTX)
    change = three_way(FIREWALL, before, {}, now, ctx=FW_CTX)
    assert (change.intent, change.clashes) == ((), ())
    assert change.payload == now
    assert [n.rule for n in change.notes] == ["released"]


def test_an_edge_inheritable_field_the_after_leaves_out_inherits() -> None:
    ctx = Context(Scope("edge", "firewall"))
    before: Json = {"syslog_forwarding": True}
    now = target(FIREWALL, before, _firewall(), ctx=ctx)
    change = three_way(FIREWALL, before, {}, now, ctx=ctx)
    inherited = target(FIREWALL, {"syslog_forwarding": None}, now, ctx=ctx)
    assert change.payload != now
    assert diff(FIREWALL, inherited, change.payload, ctx.scope) == ()


def test_an_item_the_before_stated_and_the_after_leaves_out_is_removed() -> None:
    before = _rules({"Web": {}, "Mail": {}})
    now = _applied(before, qos(rule("Web"), rule("Mail"), rule("Voice")))
    change = _qos(before, _rules({"Web": {}}), now)
    assert [type(e) for e in change.intent] == [Remove]
    assert _names(change.payload) == ["Web", "Voice"]


def test_a_rule_the_before_created_and_the_after_drops_is_removed() -> None:
    before = _rules({"Web": {"match": {"dscp": 10}}})
    now = _applied(before, qos(rule("Mail")))
    change = _qos(before, {}, now)
    assert [(type(e), e.path.steps[-1]) for e in change.intent] == [
        (Remove, ItemStep("Web"))
    ]
    assert _names(change.payload) == ["Mail"]


@pytest.mark.parametrize(
    "selector",
    [{"segmentId": 0}, {"segmentId": 0, "name": "Global Segment"}],
)
def test_rules_the_before_stated_go_when_the_after_lists_their_segment_without_them(
    selector: Json,
) -> None:
    rules: Json = [{"name": "1", **_allowed()}, {"name": "2", **_allowed()}]
    before: Json = {"segments": [{**GLOBAL, "outbound": rules}]}
    now = target(FIREWALL, before, _firewall(), ctx=FW_CTX)
    after: Json = {"segments": [{"segment": selector}]}
    change = three_way(FIREWALL, before, after, now, ctx=FW_CTX)
    assert {(type(e), e.path) for e in change.intent} == {
        (Remove, OUTBOUND.child(ItemStep("1"))),
        (Remove, OUTBOUND.child(ItemStep("2"))),
    }
    assert _fw_names(change.payload) == []


@pytest.mark.parametrize("after", [{}, {"atp_enabled": True}])
def test_leaving_a_segment_out_keeps_its_entry_and_what_the_vco_added(
    after: Json,
) -> None:
    before = _outbound({"Web": _allowed()})
    now = target(FIREWALL, before, _firewall(_fw_rule("Old")), ctx=FW_CTX)
    cast("Any", now)["segments"][0]["outbound"].append(_fw_rule("Vco"))
    change = three_way(FIREWALL, before, after, now, ctx=FW_CTX)
    assert change.clashes == ()
    assert [
        (type(e), e.path.steps[-1]) for e in change.intent if not isinstance(e, Set)
    ] == [(Remove, ItemStep("Web"))]
    assert [e.path for e in change.intent if isinstance(e, Set)] == (
        [Path((FieldStep("atp_enabled"),))] if after else []
    )
    assert _fw_names(change.payload) == ["Old", "Vco"]


def test_leaving_a_qos_segment_out_removes_only_the_rules_the_before_named() -> None:
    before = _rules({"Web": {"match": {"dscp": 10}}})
    now = _applied(before, qos(rule("Old")))
    qos_rules(now).append(rule("Voice"))
    plan = plan_row("QOS", now, {}, CTX, before=before)
    assert [(type(e), e.path.steps[-1]) for e in plan.edits] == [
        (Remove, ItemStep("Web"))
    ]
    assert _names(plan.payload) == ["Old", "Voice"]


def test_a_segment_entry_the_before_added_is_kept_when_the_after_leaves_it_out() -> (
    None
):
    before = _outbound({"Web": _allowed()})
    now = target(FIREWALL, before, {"segments": []}, ctx=FW_CTX)
    change = three_way(FIREWALL, before, {}, now, ctx=FW_CTX)
    assert cast("Any", change.payload)["segments"][0]["segment"]["name"] == (
        "Global Segment"
    )
    assert _fw_names(change.payload) == []


@pytest.mark.parametrize(
    "after",
    [{"segments": {"Global Segment": {"rules": {"Web": {"match": {"dscp": 1}}}}}}, {}],
    ids=["mapping form", "nothing"],
)
def test_a_segment_entry_selector_in_the_before_is_never_owned(after: Json) -> None:
    web: Json = {"name": "Web", "match": {"dscp": 1}}
    before: Json = {"segments": [{**GLOBAL, "rules": [web]}]}
    now = _applied(before, qos(rule("Web")))
    change = _qos(before, after, now)
    assert change.clashes == ()
    assert [type(e) for e in change.intent] == ([] if after else [Remove])
    assert cast("Any", change.payload)["segments"][0]["segment"] == GLOBAL["segment"]


def _filters(*names: str) -> Json:
    found: list[Json] = [
        {"id": str(uuid.UUID(int=n + 1)), "name": name, "rules": []}
        for n, name in enumerate(names)
    ]
    segment: Json = {
        "segment": {"segmentId": 0, "name": "g"},
        "bgp": {"filters": found},
    }
    return {"segments": [segment]}


def _filter_names(value: Any) -> list[Any]:
    return [f["name"] for f in value["segments"][0]["bgp"]["filters"]]


@pytest.mark.parametrize("order", [("F2", "F0"), ("F0", "F2")])
def test_a_new_item_beside_one_deleted_in_the_vco_is_no_rename(
    order: tuple[str, str],
) -> None:
    ctx = Context(Scope("profile", "deviceSettings"))
    stated_filters: Json = {
        "segments": {"g": {"bgp": {"filters": {"F1": {}, "F2": {}}}}}
    }
    now = target(DEVICE, stated_filters, _filters("F1", "F2"), ctx=ctx)
    del cast("Any", now)["segments"][0]["bgp"]["filters"][0]
    after: Json = {"segments": {"g": {"bgp": {"filters": {n: {} for n in order}}}}}
    change = three_way(DEVICE, stated_filters, after, now, ctx=ctx)
    assert change.clashes == ()
    assert [type(e) for e in change.intent] == [Remove, Add]
    assert _filter_names(change.payload) == ["F2", "F0"]


def test_the_same_rename_in_the_change_and_the_vco_is_no_clash() -> None:
    before = _outbound({"Web": _allowed()})
    after = _outbound({"Site": {"_was": ["Web"], **_allowed()}})
    now = target(FIREWALL, before, _firewall(_fw_rule("Web")), ctx=FW_CTX)
    renamed = target(FIREWALL, after, now, ctx=FW_CTX)
    change = three_way(FIREWALL, before, after, renamed, ctx=FW_CTX)
    assert change.clashes == ()
    assert _fw_names(change.payload) == ["Site"]
    assert diff(FIREWALL, renamed, change.payload, PROFILE_FW) == ()


def test_a_responder_renamed_since_the_before_is_removed_when_left_out() -> None:
    logical_id = "00000000-0000-0000-0000-0000000001d9"
    responders: Json = [{"name": "0", "logicalId": logical_id}]
    before: Json = {"segments": {"a": {"routes": {"icmpResponders": responders}}}}
    held: Json = [{"name": "a", "logicalId": logical_id}]
    now: Json = {
        "segments": [{"segment": {"name": "a"}, "routes": {"icmpResponders": held}}]
    }
    ctx = Context(Scope("edge", "deviceSettings"), names=LOOKUP)
    change = _three_way((DEVICE, ctx, before, {}, now, True))
    assert change.clashes == ()
    segment = cast("Any", change.payload)["segments"][0]
    kept = segment.get("routes", {}).get("icmpResponders", [])
    assert [r for r in kept if r.get("logicalId") == logical_id] == []


@pytest.mark.parametrize(
    "ids",
    [[{"ruleLogicalId": str(uuid.UUID(int=n))} for n in (1, 2)], [{}, {}]],
)
def test_a_rename_in_the_vco_and_another_in_the_after_clash(
    ids: list[dict[str, Json]],
) -> None:
    before = _rules({"Web": {"match": {"dscp": 1}}})
    now = _applied(before, qos(rule("Web", **ids[0]), rule("Mail", **ids[1])))
    _rule_at(now, "Web")["name"] = "Site"
    after = _rules({"Portal": {"_was": ["Web"], "match": {"dscp": 1}}})
    change = _qos(before, after, now)
    assert change.clashes != ()
    assert _names(change.payload) == ["Site", "Mail"]
    assert diff(QOS, now, change.payload, PROFILE_QOS) == ()


def test_change_only_an_item_deleted_in_the_vco_both_documents_state_is_drift() -> None:
    before = _rules({"Web": {"match": {"dscp": 10}}, "Mail": {"match": {"dscp": 10}}})
    after = _rules({"Web": {"match": {"dscp": 10}}, "Mail": {"match": {"dscp": 10}}})
    applied = _applied(before, qos(rule("Web"), rule("Mail")))
    now = copy_json(applied)
    del qos_rules(now)[1]
    first = _qos(before, after, now, enforce=False)
    assert (first.intent, first.clashes) == ((), ())
    assert [(type(e), e.path.steps[-1]) for e in first.drift] == [
        (Remove, ItemStep("Mail"))
    ]
    assert first.payload == now
    second = _qos(after, after, first.payload, enforce=False)
    assert second.intent == ()
    assert second.drift == first.drift
    assert second.payload == now


def _placed() -> tuple[Json, Json]:
    before = _rules(
        {
            "Web": {"match": {"dscp": 10}},
            "Mail": {"_position": {"after": "Web"}},
            "Voice": {"_position": {"after": "Mail"}},
        }
    )
    stored = _applied(before, qos(rule("Web"), rule("Mail"), rule("Voice")))
    assert _names(stored) == ["Web", "Mail", "Voice"]
    reordered = copy_json(stored)
    rules = qos_rules(reordered)
    rules.insert(0, rules.pop(1))
    return before, reordered


def test_a_vco_reorder_keeps_a_value_edit_and_refuses_a_move() -> None:
    before, now = _placed()
    edited = _rules(
        {
            "Web": {"match": {"dscp": 12}},
            "Mail": {"_position": {"after": "Web"}},
            "Voice": {"_position": {"after": "Mail"}},
        }
    )
    change = _qos(before, edited, now)
    assert change.clashes == ()
    assert [type(e) for e in change.intent] == [Set]
    assert [type(e) for e in change.drift] == [Move]
    assert _names(change.payload) == ["Mail", "Web", "Voice"]
    assert _dscp(change.payload, "Web") == 12
    moved = _rules(
        {
            "Web": {"match": {"dscp": 10}},
            "Voice": {"_position": {"after": "Web"}},
            "Mail": {"_position": {"after": "Voice"}},
        }
    )
    refused = _qos(before, moved, now)
    assert refused.clashes
    assert all(c.path.steps[:-1] == RULES.steps for c in refused.clashes)
    assert refused.payload == now


def test_a_change_both_moved_is_refused_with_each_place() -> None:
    before = _rules({"Web": {"match": {"dscp": 10}}, "Mail": {"match": {"dscp": 10}}})
    after = _rules({"Web": {"match": {"dscp": 12}}, "Mail": {"match": {"dscp": 12}}})
    applied = _applied(before, qos(rule("Web"), rule("Mail")))
    now = _changed(_changed(applied, "Web", dscp=20), "Mail", dscp=30)
    change = _qos(before, after, now)
    dscp = (FieldStep("match"), FieldStep("dscp"))
    assert change.clashes == (
        Clash(Path((*RULES.steps, ItemStep("Web"), *dscp)), 10, 12, 20),
        Clash(Path((*RULES.steps, ItemStep("Mail"), *dscp)), 10, 12, 30),
    )
    assert change.payload == now
    assert change.reverting == ()


def test_a_move_both_the_change_and_the_vco_made_is_no_clash() -> None:
    before = _rules(
        {
            "Web": {},
            "Mail": {"_position": {"after": "Web"}},
            "Voice": {"_position": {"after": "Mail"}},
        }
    )
    now = _applied(before, qos(rule("Web"), rule("Mail"), rule("Voice")))
    rules = qos_rules(now)
    rules.insert(0, rules.pop(2))
    after = _rules({"Web": {}, "Mail": {"_position": {"after": "Web"}}, "Voice": {}})
    change = _qos(before, after, now)
    assert [type(e) for e in change.intent] == [Move]
    assert change.clashes == ()
    assert change.payload == now


def test_change_only_an_unpositioned_add_beside_a_rule_the_vco_deleted_goes_last() -> (
    None
):
    before = _rules({"Web": {"match": {"dscp": 1}}, "Mail": {"match": {"dscp": 2}}})
    now = _applied(before, qos(rule("Web"), rule("Mail")))
    del qos_rules(now)[1]
    after = _rules(
        {
            "Web": {"match": {"dscp": 1}},
            "Mail": {"match": {"dscp": 2}},
            "New": {"match": {"dscp": 3}},
        }
    )
    change = _qos(before, after, now, enforce=False)
    assert change.clashes == ()
    assert _names(change.payload) == ["Web", "New"]


def test_a_rename_while_a_field_both_documents_state_drifted_is_a_key_set() -> None:
    before = _rules({"A": {"match": {"dscp": 1}}})
    now = _changed(_applied(before, qos(rule("A"), rule("B"))), "A", dscp=7)
    change = _qos(before, _rules({"A2": {"_was": ["A"], "match": {"dscp": 1}}}), now)
    assert change.clashes == ()
    assert [(type(e), e.path.steps[-2:]) for e in change.intent] == [
        (Set, (ItemStep("A"), FieldStep("name")))
    ]
    assert _names(change.payload) == ["A2", "B"]
    assert _dscp(change.payload, "A2") == 7


def test_a_firewall_rename_while_a_stated_field_drifted_is_a_key_set() -> None:
    before = _outbound({"A": _allowed()})
    now = target(FIREWALL, before, _firewall(_fw_rule("A"), _fw_rule("B")), ctx=FW_CTX)
    cast("Any", now)["segments"][0]["outbound"][0]["action"]["allow_or_deny"] = "deny"
    after = _outbound({"A2": {"_was": ["A"], **_allowed()}})
    change = three_way(FIREWALL, before, after, now, ctx=FW_CTX)
    assert change.clashes == ()
    assert [type(e) for e in change.intent] == [Set]
    assert _fw_names(change.payload) == ["A2", "B"]


def test_a_scalar_list_value_the_change_edits_is_sent_whole() -> None:
    before: Json = {"services": {"ssh": {"enabled": True, "allow_selected_ip": ["1"]}}}
    now = target(FIREWALL, before, _firewall(), ctx=FW_CTX)
    cast("Any", now)["services"]["ssh"]["allowSelectedIp"].append("2")
    after: Json = {
        "services": {"ssh": {"enabled": True, "allow_selected_ip": ["1", "3"]}}
    }
    change = three_way(FIREWALL, before, after, now, ctx=FW_CTX)
    assert change.clashes == ()
    assert [type(e) for e in change.reverting] == [Remove]
    assert cast("Any", change.payload)["services"]["ssh"]["allowSelectedIp"] == [
        "1",
        "3",
    ]


@pytest.mark.parametrize(
    "after",
    [
        {"atp_enabled": True},
        {"services": {"snmp": {"enabled": True}}},
        {"services": {"ssh": {"enabled": False}}},
    ],
)
def test_change_only_a_scalar_list_value_the_change_leaves_alone_keeps_its_drift(
    after: dict[str, Any],
) -> None:
    ssh: dict[str, Json] = {"enabled": True, "allow_selected_ip": ["1"]}
    before: Json = {"services": {"ssh": ssh}}
    now = target(FIREWALL, before, _firewall(), ctx=FW_CTX)
    cast("Any", now)["services"]["ssh"]["allowSelectedIp"].append("2")
    services = {**after.get("services", {})}
    services["ssh"] = {**ssh, **services.get("ssh", {})}
    change = three_way(
        FIREWALL,
        before,
        {**after, "services": services},
        now,
        enforce=False,
        ctx=FW_CTX,
    )
    assert change.clashes == ()
    assert change.reverting == ()
    assert len(change.intent) == 1
    payload = cast("Any", change.payload)["services"]["ssh"]
    assert payload["allowSelectedIp"] == ["1", "2"]


def test_a_list_value_the_change_edits_reverts_an_item_added_in_the_vco() -> None:
    before = _rules([rule("Web"), rule("Mail")])
    after = _rules([rule("Web", match={"dscp": 12}), rule("Mail")])
    now = _applied(before, qos(rule("Web"), rule("Mail")))
    qos_rules(now).append(rule("Voice"))
    change = _qos(before, after, now)
    assert change.clashes == ()
    assert [type(e) for e in change.drift] == [Add]
    assert [(type(e), e.path.steps[-1]) for e in change.reverting] == [
        (Remove, ItemStep("Voice"))
    ]
    assert _names(change.payload) == ["Web", "Mail"]
    assert _dscp(change.payload, "Web") == 12


def test_change_only_a_list_value_left_alone_keeps_an_item_added_in_the_vco() -> None:
    before = _outbound([_fw_rule("Web"), _fw_rule("Mail")])
    after = {**_outbound([_fw_rule("Web"), _fw_rule("Mail")]), "atp_enabled": True}
    now = target(FIREWALL, before, _firewall(), ctx=FW_CTX)
    cast("Any", now)["segments"][0]["outbound"].append(_fw_rule("Voice"))
    change = three_way(FIREWALL, before, after, now, enforce=False, ctx=FW_CTX)
    assert change.clashes == ()
    assert change.reverting == ()
    assert [type(e) for e in change.drift] == [Add]
    assert [e.path for e in change.intent] == [Path((FieldStep("atp_enabled"),))]
    assert _fw_names(change.payload) == ["Web", "Mail", "Voice"]


def test_one_gone_and_one_new_rule_is_a_likely_rename() -> None:
    before = _outbound({"Web": {}, "Mail": {}})
    after = _outbound({"Web": {}, "Post": _allowed()})
    now = target(
        FIREWALL, before, _firewall(_fw_rule("Web"), _fw_rule("Mail")), ctx=FW_CTX
    )
    change = three_way(FIREWALL, before, after, now, ctx=FW_CTX)
    likely = [n for n in change.notes if n.rule == "likely_rename"]
    assert [(n.path, n.names) for n in likely] == [
        (OUTBOUND.child(ItemStep("Mail")), ("Mail", "Post"))
    ]
    assert _fw_names(change.payload) == ["Web", "Post"]


def test_no_before_document_is_the_two_way_reading() -> None:
    now = qos(rule("Web"), rule("Mail"))
    after = _rules({"Web": {"match": {"dscp": 12}}})
    change = _qos(None, after, now)
    assert change.two_way is True
    assert change.drift == ()
    assert diff(QOS, now, change.payload, PROFILE_QOS) == change.intent
    assert diff(QOS, _applied(after, now), change.payload, PROFILE_QOS) == ()


@pytest.mark.parametrize(
    ("after", "edits"),
    [
        ({"Web": {"match": {"dscp": 10}}}, []),
        ({"Web": {"match": {"dscp": 12}}}, [Set]),
        ({}, [Remove]),
    ],
    ids=["restated", "edited", "dropped"],
)
def test_an_add_in_the_before_counts_as_done(after: Json, edits: list[type]) -> None:
    before = _rules({"Web": {"_op": "add", "match": {"dscp": 10}}})
    now = _applied(before, qos(rule("Mail")))
    change = _qos(before, _rules(after), now)
    assert [type(e) for e in change.intent] == edits
    assert (change.drift, change.clashes) == ((), ())


def test_an_add_of_a_new_item_in_the_before_reads_as_the_item_it_made() -> None:
    before = _rules({"+a": {"_op": "add", "name": "New", "match": {"dscp": 10}}})
    now = _applied(before, qos(rule("Mail")))
    change = _qos(before, _rules({"New": {"match": {"dscp": 10}}}), now)
    assert (change.intent, change.drift, change.notes) == ((), (), ())


def test_a_before_placement_whose_anchor_the_vco_deleted_is_dropped() -> None:
    before = _rules({"Web": {"_position": {"before": "Mail"}, "match": {"dscp": 10}}})
    now = _applied(before, qos(rule("Mail"), rule("Web"), rule("Voice")))
    del qos_rules(now)[1]
    change = _qos(before, _rules({"Web": {"match": {"dscp": 12}}}), now)
    assert [type(e) for e in change.intent] == [Set]
    assert (change.drift, change.clashes) == ((), ())
    assert _names(change.payload) == ["Web", "Voice"]


def test_a_before_not_idempotent_to_read_again_is_noted() -> None:
    web_id = str(uuid.UUID(int=1))
    stored = _firewall(_fw_rule("Web", ruleLogicalId=web_id))
    before = _outbound({web_id: {"name": "Web2"}})
    now = target(FIREWALL, before, stored, ctx=FW_CTX)
    change = three_way(FIREWALL, before, _outbound({"Web2": {}}), now, ctx=FW_CTX)
    assert [(n.path, n.rule) for n in change.notes] == [
        (OUTBOUND.child(ItemStep("Web2")), "not_idempotent")
    ]


def test_a_refusal_reading_the_before_names_the_before() -> None:
    now = qos(rule("Web"))
    with pytest.raises(DocumentError) as raised:
        _ = _qos(_rules({"Web": {"_was": "Old"}}), {}, now)
    assert raised.value.rule == "directive"
    assert raised.value.data["document"] == "before"


def test_an_anchor_on_an_item_the_after_leaves_out_is_refused_naming_it() -> None:
    ctx = Context(Scope("edge", "firewall"))
    forward: Json = {"match": {}, "action": {"type": "port_forwarding"}}
    stored: Json = {"inbound": [{"name": n, **forward} for n in ("1", "b")]}
    before: Json = {"inbound": {"b": {"_position": {"after": "1"}}}}
    added: Json = {"name": "a", **forward, "_position": {"after": "b"}}
    now = target(FIREWALL, before, stored, ctx=ctx)
    with pytest.raises(DocumentError) as raised:
        _ = three_way(FIREWALL, before, {"inbound": {"a": added}}, now, ctx=ctx)
    assert raised.value.rule == "anchor"
    assert raised.value.data == {"anchor": "b"}


def _imports(source: str) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
            found.update(f"{node.module}.{alias.name}" for alias in node.names)
        elif isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
    return found


def test_the_three_way_reading_is_imported_by_the_row_contract_alone() -> None:
    sources = engine_sources()
    importers = {
        module
        for module, source in sources.items()
        if "pyvelo.engine.change" in _imports(source)
    }
    assert importers == {"pyvelo.engine.contracts"}
    for module in ("pyvelo.engine.change", "pyvelo.engine.stated"):
        assert "pyvelo.engine.repairs" not in _imports(sources[module])


def _three_way(case: ThreeWayCase, *, enforce: bool = True) -> Change:
    root, ctx, before, after, now, _ = case
    try:
        return three_way(root, before, after, now, enforce=enforce, ctx=_counted(ctx))
    except DocumentError as error:
        refused = error
    event(f"refused: {refused.rule}")
    if _reads(case, before) and _reads(case, after):
        event(f"refused though both read: {refused.rule}")
        if ctx.scope.module in {"QOS", "firewall"}:
            assert refused.rule not in {"invalid", "exists"}, refused
    return reject()


def _reads(case: ThreeWayCase, document: Json) -> bool:
    root, ctx, *_, now, _ = case
    try:
        read_document(root, document, now, ctx=ctx)
    except DocumentError:
        return False
    return True


def _counted(ctx: Context) -> Context:
    ids = itertools.count()
    return replace(ctx, new_id=lambda _: f"00000000-0000-4000-9000-{next(ids):012d}")


def _idempotent(case: ThreeWayCase, document: Json, stored: Json) -> bool:
    root, ctx, *_ = case
    try:
        reading = read_document(root, document, stored, ctx=ctx)
    except DocumentError as error:
        event(f"refused: {error.rule}")
        return False
    return not any(n.rule == "not_idempotent" for n in reading.notes)


def _without_drift(case: ThreeWayCase) -> bool:
    root, ctx, before, _, now, _ = case
    if not _idempotent(case, before, now):
        return False
    reading = read_document(root, before, now, ctx=ctx)
    if plan_edits(root, now, reading, ctx.scope):
        event("the before reads again to a change")
        return False
    return True


def _goal(case: ThreeWayCase) -> Json:
    root, ctx, before, after, now, _ = case
    held = stated(root, before, now, ctx.scope)
    places = tuple(OwnedPlace(p) for p in held.owned)
    return read_document(root, after, now, owns=places, ctx=_counted(ctx)).value


def _exact(case: ThreeWayCase, change: Change) -> list[Path]:
    root, ctx, _, after, now, _ = case
    lists = names_of(root, after, now, ctx.scope).lists
    return [at for at in lists if any(_under(e.path, at) for e in change.intent)]


def _left_out(case: ThreeWayCase) -> tuple[list[Path], list[Path]]:
    root, ctx, before, after, now, _ = case
    named = names_of(root, before, now, ctx.scope)
    later = names_of(root, after, now, ctx.scope)
    gone = [
        path
        for path in named.items - later.items - named.deleted
        if isinstance(path.steps[-1], ItemStep)
        and Path(path.steps[:-1]) not in later.lists
        and not any(_under(path, whole) for whole in named.whole)
        and not isinstance(value_at(root, now, path, scope=ctx.scope), Absent)
    ]
    return (
        [p for p in gone if not is_segment_entry(p)],
        [p for p in gone if is_segment_entry(p)],
    )


def _assert_left_out(case: ThreeWayCase, payload: Json) -> None:
    root, ctx, *_ = case
    removed, kept = _left_out(case)
    if removed:
        event("an item the before named and the after leaves out")
    if kept:
        event("a segment entry the after leaves out")
    for path in removed:
        assert isinstance(value_at(root, payload, path, scope=ctx.scope), Absent), path
    for path in kept:
        held = value_at(root, payload, path, scope=ctx.scope)
        assert not isinstance(held, Absent), path


def _under(path: Path, above: Path) -> bool:
    return path.steps[: len(above.steps)] == above.steps


@PROPERTY_SETTINGS
@given(three_way_cases(LOOKUP, drifting=False, complete=False))
def test_t1_with_no_drift_the_intent_is_the_two_way_reading_owning_the_before(
    case: ThreeWayCase,
) -> None:
    root, ctx, before, after, now, drifted = case
    assume(not drifted and _without_drift(case))
    change = _three_way(case)
    owned = stated(root, before, now, ctx.scope)
    places = tuple(OwnedPlace(p) for p in owned.owned)
    reading = read_document(root, after, now, owns=places, ctx=_counted(ctx))
    alone = _three_way((root, ctx, None, after, now, drifted))
    two_way = read_document(root, after, now, ctx=_counted(ctx))
    judged()
    assert change.intent == plan_edits(root, now, reading, ctx.scope)
    assert alone.intent == plan_edits(root, now, two_way, ctx.scope)
    assert alone.drift == ()
    if not change.clashes:
        _assert_left_out(case, change.payload)


@PROPERTY_SETTINGS
@given(three_way_cases(LOOKUP, drifting=False, dropping=True, complete=False))
def test_t1_a_place_the_before_stated_and_the_after_leaves_out_is_owned(
    case: ThreeWayCase,
) -> None:
    root, ctx, before, after, now, _ = case
    assume(_without_drift(case))
    change = _three_way(case)
    owned = stated(root, before, now, ctx.scope)
    places = tuple(OwnedPlace(p) for p in owned.owned)
    reading = read_document(root, after, now, owns=places, ctx=_counted(ctx))
    plain = read_document(root, after, now, ctx=_counted(ctx))
    if diff(root, plain.value, reading.value, ctx.scope) == ():
        event("the owned places change nothing")
        return
    event("the owned places change the reading")
    judged()
    assert change.intent == plan_edits(root, now, reading, ctx.scope)
    assert change.payload == reading.value or not diff(
        root, reading.value, change.payload, ctx.scope
    )
    _assert_left_out(case, change.payload)


def _renamed(edit: Set | Replace) -> Set | Replace:
    steps, after = edit.path.steps, edit.after
    if len(steps) < 2 or not isinstance(steps[-2], ItemStep):
        return edit
    if not isinstance(after, str | int) or isinstance(after, bool):
        return edit
    return replace(edit, path=Path((*steps[:-2], ItemStep(after), steps[-1])))


def _list_of(edit: Add | Move | Remove) -> Path:
    return edit.path if isinstance(edit, Add) else Path(edit.path.steps[:-1])


def _drifted_lists(change: Change) -> frozenset[Path]:
    removed = {e.path for e in change.intent if isinstance(e, Remove)}
    moved = {e for e in change.intent if isinstance(e, Move)}
    return frozenset(
        _list_of(e)
        for e in change.drift
        if isinstance(e, Add | Move | Remove)
        and not (isinstance(e, Remove) and e.path in removed)
        and not (isinstance(e, Move) and e in moved)
    )


def _under_any(path: Path, places: list[Path]) -> bool:
    return any(_under(path, at) for at in places)


@dataclass(slots=True)
class _Judge:
    root: Object
    scope: Scope
    drifted: frozenset[Path]
    exact: list[Path]
    work: Json
    shared: frozenset[Move] = frozenset()
    unplaced: frozenset[Path] = frozenset()

    def same(self, path: Path, value: Value) -> bool | None:
        held = value_at(self.root, self.work, path, scope=self.scope)
        if isinstance(held, Absent) and isinstance(value, Absent):
            return True
        try:
            again = apply(self.root, [Set(path, held, value)], self.work, self.scope)
        except EditError:
            return None
        return diff(self.root, self.work, again, self.scope) == ()

    def alike(self, path: Path, item: Json) -> bool:
        place = place_at(self.root, self.work, path, self.scope)
        held = value_at(self.root, self.work, path, scope=self.scope)
        if place is None or isinstance(held, Absent):
            return False
        return diff_at(place, held, item, self.scope) == ()

    def placed(self, edit: Add | Move, place: Place) -> str:
        anchored = edit.after is None or not isinstance(
            value_at(
                self.root,
                self.work,
                _list_of(edit).child(edit.after),
                scope=self.scope,
            ),
            Absent,
        )
        if own_order(place) or _under_any(edit.path, self.exact):
            return "apply" if anchored else "lost"
        free = isinstance(edit, Add) and edit.after is None
        if anchored and (free or _list_of(edit) not in self.drifted):
            return "apply"
        return "clash"

    def judge(self, edit: Edit) -> tuple[bool, Edit | None]:
        match edit:
            case Set() | Replace():
                return self.value(edit)
            case Remove():
                return self.removed(edit)
            case Add():
                return self.added(edit, edit.item)
            case Move():
                return self.moved(edit)

    def value(self, edit: Set | Replace) -> tuple[bool, Edit | None]:
        done, was = self.same(edit.path, edit.after), self.same(edit.path, edit.before)
        if done is None:
            renamed = _renamed(edit)
            held = renamed != edit and self.same(renamed.path, edit.after)
            return not (isinstance(edit.after, Absent) or held), None
        if done:
            return False, None
        return not was, edit if was else None

    def removed(self, edit: Remove) -> tuple[bool, Edit | None]:
        held = value_at(self.root, self.work, edit.path, scope=self.scope)
        if isinstance(held, Absent):
            return False, None
        if isinstance(edit.path.steps[-1], ItemStep):
            return False, edit
        return (False, edit) if self.alike(edit.path, edit.item) else (True, None)

    def moved(self, edit: Move) -> tuple[bool, Edit | None]:
        held = value_at(self.root, self.work, edit.path, scope=self.scope)
        place = place_at(self.root, self.work, _list_of(edit), self.scope)
        if isinstance(held, Absent) or place is None or edit in self.shared:
            return False, None
        placed = self.placed(edit, place)
        return placed == "clash", edit if placed == "apply" else None

    def added(self, edit: Add, item: Json) -> tuple[bool, Edit | None]:
        place = place_at(self.root, self.work, edit.path, self.scope)
        holder = value_at(self.root, self.work, edit.path, scope=self.scope)
        if place is None or not isinstance(holder, list):
            return True, None
        key = pairing.key_of(place, item, self.scope)
        at = edit.path if key is None else edit.path.child(ItemStep(key))
        if key is not None:
            held = value_at(self.root, self.work, at, scope=self.scope)
            if not isinstance(held, Absent):
                return not self.alike(at, item), None
        placed = self.placed(edit, place)
        if placed == "lost" or (placed == "clash" and at in self.unplaced):
            keys = pairing.ListKeys(place, holder, self.scope)
            last = keys.step(holder, len(holder) - 1) if holder else None
            return False, replace(edit, after=last)
        return placed == "clash", edit if placed == "apply" else None

    def run(self, edit: Edit) -> bool:
        bad, sent = self.judge(edit)
        if sent is not None:
            try:
                self.work = apply(self.root, [sent], self.work, self.scope)
            except EditError:
                return True
        return bad


@PROPERTY_SETTINGS
@given(three_way_cases(LOOKUP))
def test_t3_a_checked_apply_changes_all_or_nothing(case: ThreeWayCase) -> None:
    root, ctx, _, _, now, _ = case
    change = _three_way(case)
    exact = _exact(case, change)
    scope = ctx.scope
    unplaced = frozenset(names_of(root, case[3], now, scope).unplaced)
    result, clashes = apply_checked(
        root,
        change.intent,
        now,
        scope,
        drift=change.drift,
        exact=exact,
        unplaced=tuple(unplaced),
    )
    made = {e for e in change.drift if isinstance(e, Move)}
    shared = frozenset(e for e in change.intent if isinstance(e, Move) and e in made)
    judge = _Judge(root, scope, _drifted_lists(change), exact, now, shared, unplaced)
    refused = [edit for edit in change.intent if judge.run(edit)]
    if refused:
        event("an edit the stored data refuses")
    judged()
    assert bool(clashes) == bool(refused), (clashes, refused)
    if clashes:
        assert result is now
        return
    assert diff(root, judge.work, result, scope) == ()


@PROPERTY_SETTINGS
@given(three_way_cases(LOOKUP))
def test_t4_change_only_outside_the_intent_and_exact_places_the_payload_is_as_stored(
    case: ThreeWayCase,
) -> None:
    root, ctx, _, _, now, _ = case
    change = _three_way(case, enforce=False)
    assume(not change.clashes)
    exact = _exact(case, change)
    goal = _goal(case)
    judged()
    for edit in diff(root, now, change.payload, ctx.scope):
        assert any(_under(edit.path, e.path) for e in change.intent) or any(
            _under(edit.path, at) for at in exact
        ), edit
    for edit in diff(root, change.payload, goal, ctx.scope):
        assert not any(_under(edit.path, at) for at in exact), edit


def _stated_by(case: ThreeWayCase, value: Json, edit: Edit) -> bool:
    root, ctx, _, after, now, _ = case
    said = stated(root, after, now, ctx.scope)
    named = said.items | said.created | said.places
    if any(_under(edit.path, at) for at in said.list_values):
        return True
    if isinstance(edit, Add):
        place = place_at(root, value, edit.path, ctx.scope)
        key = None if place is None else pairing.key_of(place, edit.item, ctx.scope)
        return key is not None and edit.path.child(ItemStep(key)) in named
    return said.says(edit.path) or edit.path in named


@PROPERTY_SETTINGS
@given(three_way_cases(LOOKUP))
def test_t6_enforce_changes_only_places_the_after_states_and_holds_them(
    case: ThreeWayCase,
) -> None:
    root, ctx, _, _, _, _ = case
    loose = _three_way(case, enforce=False)
    enforced = _three_way(case)
    assume(not loose.clashes and not enforced.clashes)
    judged()
    assert (enforced.intent, enforced.drift) == (loose.intent, loose.drift)
    for edit in diff(root, loose.payload, enforced.payload, ctx.scope):
        assert _stated_by(case, loose.payload, edit), edit
    goal = _goal(case)
    for edit in diff(root, enforced.payload, goal, ctx.scope):
        assert isinstance(edit, Move) or not _stated_by(case, enforced.payload, edit), (
            edit
        )


@PROPERTY_SETTINGS
@given(three_way_cases(LOOKUP))
def test_t5_the_after_document_as_the_before_has_no_intent(
    case: ThreeWayCase,
) -> None:
    root, ctx, _, after, now, _ = case
    assume(_idempotent(case, after, now))
    change = _three_way(case)
    assume(not change.clashes)
    try:
        again = three_way(root, after, after, change.payload, ctx=ctx)
    except DocumentError as error:
        event(f"refused: {error.rule}")
        reject()
    judged()
    assert again.intent == ()


def _removes_only(edit: Edit) -> bool:
    if not isinstance(edit, Set | Replace):
        return False
    was, now = edit.before, edit.after
    return (
        isinstance(was, list) and isinstance(now, list) and all(i in was for i in now)
    )


def _resets_to_default(root: Object, payload: Json, edit: Add, scope: Scope) -> bool:
    place = place_at(root, payload, edit.path, scope)
    if place is None or place.field is None:
        return False
    default = default_of(place.field, scope)
    held = value_at(root, payload, edit.path, scope=scope)
    return not isinstance(default, Absent) and held == default


def _excused(
    case: ThreeWayCase,
    payload: Json,
    edit: Edit,
    named: AbstractSet[Path],
    lists: AbstractSet[Path],
) -> bool:
    root, scope = case[0], case[1].scope
    under = any(_under(edit.path, place) for place in named)
    if isinstance(edit, Add):
        return under and _resets_to_default(root, payload, edit, scope)
    if isinstance(edit, Move):
        return False
    return under or (edit.path in lists and _removes_only(edit))


def _group_mates(
    root: Object, now: Json, places: frozenset[Path], scope: Scope
) -> set[Path]:
    mates: set[Path] = set()
    for path in places:
        step = path.steps[-1] if path.steps else None
        if not isinstance(step, FieldStep):
            continue
        above = Path(path.steps[:-1])
        place = place_at(root, now, above, scope)
        obj = None if place is None else place.node
        if not isinstance(obj, Object) or step.wire not in obj.by_wire_or_key:
            continue
        attr = obj.by_wire_or_key[step.wire].attr
        for group in obj.groups:
            if attr in group.members:
                wires = (obj.field(member).wire for member in group.members)
                mates.update(above.child(FieldStep(wire)) for wire in wires)
    return mates


def _unheld_and_unnamed(case: ThreeWayCase, payload: Json) -> tuple[list[Edit], bool]:
    root, ctx, before, after, now, _ = case
    scope = ctx.scope
    stating = stated(root, after, now, scope)
    held = stated(root, before, now, scope)
    naming = names_of(root, before, now, scope)
    items = {item for item in naming.items if not is_segment_entry(item)}
    mates = _group_mates(root, now, held.places, scope)
    named = (
        (held.places | held.created | held.consequences | naming.whole | items)
        | set(naming.lists)
        | mates
    )
    sent = diff(root, now, payload, scope)
    left = [
        edit
        for edit in stating.unheld(sent)
        if not _excused(case, payload, edit, named, held.lists)
        and not (
            isinstance(edit, Set)
            and isinstance(edit.after, Absent)
            and edit.path in held.whole_sections - stating.merged
        )
    ]
    return left, any(not stating.holds(edit) for edit in sent)


_DUAL_RULES = (FieldStep("nat"), FieldStep("dualRules"))


def _without_dual_rule_moves(left: list[Edit], sent: tuple[Edit, ...]) -> list[Edit]:
    shrunk = {
        _list_of(e)
        for e in sent
        if isinstance(e, Remove) and _list_of(e).steps[-2:] == _DUAL_RULES
    }
    return [e for e in left if not (isinstance(e, Move) and _list_of(e) in shrunk)]


def _without_an_edge_copy(after: Json) -> ThreeWayCase:
    return (
        schema_of(DeviceSettingsData),
        Context(Scope("edge", "deviceSettings"), names=LOOKUP),
        {},
        after,
        {"lan": {}, "segments": []},
        True,
    )


@PROPERTY_SETTINGS
@example(_without_an_edge_copy({"l2_settings": {"arp_dead_timeout_minutes": 0}}))
@example(
    _without_an_edge_copy(
        {
            "globalIPv6Settings": {
                "advancedConfiguration": {"enforceExtensionHeaderValidation": True}
            }
        }
    )
)
@given(three_way_cases(LOOKUP, complete=False))
def test_c2_every_edit_the_three_way_reading_sends_is_held(case: ThreeWayCase) -> None:
    root, ctx, _, after, stored, _ = case
    change = _three_way(case)
    assume(not change.clashes)
    left, unheld = _unheld_and_unnamed(case, change.payload)
    stating = stated(root, after, stored, ctx.scope)
    built = [e for e in left if fills_its_layer_defaults(root, stating, e, ctx.scope)]
    if built:
        event("a built object given the defaults its layer fills")
    left = [e for e in left if e not in built]
    before = Locator(root, stored, ctx.scope)
    after_read = Locator(root, change.payload, ctx.scope)
    remaining = [
        e
        for e in left
        if not follows_section_transition(stating, e, before, after_read, ctx)
    ]
    if len(remaining) < len(left):
        event("a declared transition between edge settings and the profile")
    left = remaining
    remaining = [
        e
        for e in left
        if not follows_item_take_over(
            e, before, after_read, ctx, said=stating, held=stating
        )
    ]
    if len(remaining) < len(left):
        event("an inheriting item taken over from its Default")
    left = remaining
    if unheld:
        event("an edit held by what the before stated")
    judged()
    sent = diff(root, stored, change.payload, ctx.scope)
    kept = _without_dual_rule_moves(left, sent)
    if len(kept) < len(left):
        event("a move in a shrunk NAT dual rule list (a pinned defect)")
    assert kept == []
    _assert_left_out(case, change.payload)


OSPF_AREA = Path(
    (
        FieldStep("models"),
        EntryStep("edge5X0"),
        FieldStep("routedInterfaces"),
        ItemStep("2"),
        FieldStep("ospf"),
        FieldStep("area"),
    )
)


def _ospf_area_case() -> ThreeWayCase:
    ctx = Context(Scope("profile", "deviceSettings"))
    stored: Json = {
        "models": {
            "edge5X0": {
                "routedInterfaces": [
                    {"name": "2", "type": "ge", "ospf": {"enabled": True, "area": [7]}}
                ],
                "lan": {"interfaces": []},
            }
        }
    }

    def doc(interface: Json) -> Json:
        return {"models": {"edge5X0": {"routedInterfaces": [interface]}}}

    before = doc({"name": "2", "ospf": {"area": [3]}})
    after = doc({"name": "2"})
    now = target(DEVICE, before, stored, ctx=ctx)
    return DEVICE, ctx, before, after, now, False


def test_an_area_the_after_leaves_out_resets_to_its_default_and_is_excused() -> None:
    case = _ospf_area_case()
    root, ctx, before, after, now, _ = case
    change = three_way(root, before, after, now, ctx=ctx)
    assert change.clashes == ()
    sent = diff(root, now, change.payload, ctx.scope)
    assert [type(e) for e in sent] == [Set]
    assert all(e.path.steps[:6] == OSPF_AREA.steps for e in sent)
    assert value_at(root, change.payload, OSPF_AREA, scope=ctx.scope) == [0]
    left, _ = _unheld_and_unnamed(case, change.payload)
    assert left == []


def test_an_add_under_a_place_the_before_never_named_is_not_excused() -> None:
    case = _ospf_area_case()
    root, ctx, before, after, now, _ = case
    change = three_way(root, before, after, now, ctx=ctx)
    payload = copy_json(change.payload)
    model = cast("Any", payload)["models"]["edge5X0"]
    model["lan"]["interfaces"].append({"name": "GE3"})
    left, _ = _unheld_and_unnamed(case, payload)
    assert [type(e) for e in left] == [Add]


def _calls(monkeypatch: pytest.MonkeyPatch, count: int) -> int:
    counted = [0]
    real = pairing.key_of

    def key_of(*args: Any) -> Any:
        counted[0] += 1
        return real(*args)

    monkeypatch.setattr(pairing, "key_of", key_of)
    stored = qos(*(rule(f"r{n}", match={"dscp": 1}) for n in range(count)))
    after = qos(*(rule(f"r{n}", match={"dscp": 2}) for n in range(count)))
    drifted = qos(*(rule(f"r{n}", match={"dscp": 1}) for n in range(count)))
    qos_rules(drifted).reverse()
    edits = diff(QOS, stored, after, PROFILE_QOS)
    drift = diff(QOS, stored, drifted, PROFILE_QOS)
    counted[0] = 0
    result, clashes = apply_checked(QOS, edits, drifted, PROFILE_QOS, drift=drift)
    assert clashes == ()
    assert all(_dscp(result, f"r{n}") == 2 for n in range(count))
    monkeypatch.undo()
    return counted[0]


def test_a_checked_apply_finds_each_item_once(monkeypatch: pytest.MonkeyPatch) -> None:
    small, large = _calls(monkeypatch, 200), _calls(monkeypatch, 2000)
    assert small > 0
    assert large <= 10 * small + 10, (small, large)


def test_drift_at_a_place_both_documents_state_is_reverted() -> None:
    document = _rules({"Web": {"match": {"dscp": 10}}, "Mail": {"match": {"dscp": 10}}})
    now = _changed(_applied(document, qos(rule("Web"), rule("Mail"))), "Mail", dscp=20)
    change = _qos(document, document, now)
    assert change.intent == ()
    assert [(type(e), cast("Set", e).after) for e in change.drift] == [(Set, 20)]
    assert [
        (type(e), e.path.steps[-3], cast("Set", e).after) for e in change.reverting
    ] == [(Set, ItemStep("Mail"), 10)]
    assert _dscp(change.payload, "Mail") == 10


def test_drift_at_an_unstated_field_of_a_stated_rule_is_kept() -> None:
    document = _rules({"Web": {"match": {"dscp": 10}}})
    now = _changed(_applied(document, qos(rule("Web"))), "Web", proto=6)
    change = _qos(document, document, now)
    assert (change.intent, change.reverting) == ((), ())
    assert change.payload == now


def test_a_rule_both_documents_state_and_the_vco_deleted_is_added_again() -> None:
    document = _rules({"Web": {"match": {"dscp": 10}}, "Mail": {"match": {"dscp": 2}}})
    now = _applied(document, qos(rule("Web"), rule("Mail")))
    del qos_rules(now)[1]
    change = _qos(document, document, now)
    assert [type(e) for e in change.reverting] == [Add]
    assert _names(change.payload) == ["Web", "Mail"]
    assert _dscp(change.payload, "Mail") == 2


def test_a_rule_added_in_the_vco_beside_rules_named_by_key_is_kept() -> None:
    document = _rules({"Web": {"match": {"dscp": 10}}})
    now = _applied(document, qos(rule("Web")))
    qos_rules(now).append(rule("Voice"))
    change = _qos(document, document, now)
    assert change.reverting == ()
    assert _names(change.payload) == ["Web", "Voice"]


def test_a_list_value_the_change_leaves_alone_drops_an_item_added_in_the_vco() -> None:
    before = _outbound([_fw_rule("Web"), _fw_rule("Mail")])
    after = {**before, "atp_enabled": True}
    now = target(FIREWALL, before, _firewall(), ctx=FW_CTX)
    cast("Any", now)["segments"][0]["outbound"].append(_fw_rule("Voice"))
    change = three_way(FIREWALL, before, after, now, ctx=FW_CTX)
    assert [(type(e), e.path.steps[-1]) for e in change.reverting] == [
        (Remove, ItemStep("Voice"))
    ]
    assert _fw_names(change.payload) == ["Web", "Mail"]


DSCP_RESET = parse_reset("segments[*].rules[*].match.dscp", QOS)


@pytest.mark.parametrize("before", [None, "stated"])
def test_a_reset_puts_an_unstated_field_back_to_its_default(before: str | None) -> None:
    document = _rules({"Web": {"match": {"proto": 6}}})
    now = _changed(_applied(document, qos(rule("Web"))), "Web", dscp=20)
    applied = None if before is None else document
    change = three_way(QOS, applied, document, now, resets=(DSCP_RESET,), ctx=CTX)
    assert _dscp(change.payload, "Web") == -1
    assert _rule_at(change.payload, "Web")["match"]["proto"] == 6
    assert three_way(QOS, applied, document, now, ctx=CTX).payload == now


def test_a_reset_leaves_a_place_the_after_states() -> None:
    document = _rules({"Web": {"match": {"dscp": 12}}})
    now = _changed(_applied(document, qos(rule("Web"))), "Web", dscp=12)
    change = three_way(QOS, document, document, now, resets=(DSCP_RESET,), ctx=CTX)
    assert _dscp(change.payload, "Web") == 12


def test_a_reset_on_an_edge_inherits() -> None:
    ctx = Context(Scope("edge", "firewall"))
    now = target(FIREWALL, {"syslog_forwarding": True}, _firewall(), ctx=ctx)
    reset = parse_reset("syslog_forwarding", FIREWALL)
    change = three_way(FIREWALL, {}, {}, now, resets=(reset,), ctx=ctx)
    inherited = target(FIREWALL, {"syslog_forwarding": None}, now, ctx=ctx)
    assert change.payload != now
    assert diff(FIREWALL, inherited, change.payload, ctx.scope) == ()


@pytest.mark.parametrize(
    "text", ["segments[*].rules[*]", "segments[*].rules", "segments"]
)
def test_a_reset_of_items_or_lists_is_refused(text: str) -> None:
    with pytest.raises(DocumentError) as refused:
        parse_reset(text, QOS)
    assert refused.value.rule == "reset_place"


def _v6_rule(name: str, rule_id: str | None) -> dict[str, Json]:
    ids: dict[str, Json] = {} if rule_id is None else {"ruleLogicalId": rule_id}
    return {"name": name, "match": {}, "action": {"type": "port_forwarding"}, **ids}


@pytest.mark.parametrize("deleted_id", [None, "a"], ids=["plain", "with an id"])
def test_a_rename_into_a_name_the_document_deletes_sends_only_what_it_states(
    deleted_id: str | None,
) -> None:
    ctx = Context(Scope("edge", "firewall"), names=LOOKUP)
    stored: Json = {
        "firewall_enabled": True,
        "inboundV6": [_v6_rule("x", "x"), _v6_rule("A", deleted_id)],
    }
    after: Json = {"inboundV6": {"A": {"_op": "delete"}, "x": {"name": "A"}}}
    case: ThreeWayCase = (FIREWALL, ctx, {}, after, stored, True)
    change = _three_way(case)
    assert change.clashes == ()
    assert change.payload == {**stored, "inboundV6": [_v6_rule("A", "x")]}
    left, _ = _unheld_and_unnamed(case, change.payload)
    assert left == []


def test_a_business_policy_rename_into_a_name_the_document_deletes_is_held() -> None:
    stored = qos(rule("x", ruleLogicalId="x"), rule("A"))
    after = _rules({"A": {"_op": "delete"}, "x": {"name": "A"}})
    case: ThreeWayCase = (QOS, CTX, {}, after, stored, True)
    change = _three_way(case)
    assert change.clashes == ()
    assert qos_rules(change.payload) == [rule("A", ruleLogicalId="x")]
    left, _ = _unheld_and_unnamed(case, change.payload)
    assert left == []


@pytest.mark.parametrize("enforce", [True, False])
def test_a_rule_the_vco_changed_is_deleted_when_the_change_deletes_it(
    enforce: bool,  # noqa: FBT001 (a parametrized test's argument)
) -> None:
    before = _rules({"Web": {"match": {"dscp": 10}}, "Mail": {"match": {"dscp": 10}}})
    now = _changed(_applied(before, qos(rule("Web"), rule("Mail"))), "Mail", dscp=20)
    after = _rules({"Web": {"match": {"dscp": 10}}, "Mail": {"_op": "delete"}})
    change = _qos(before, after, now, enforce=enforce)
    assert change.clashes == ()
    assert [(type(e), e.path.steps[-1]) for e in change.intent] == [
        (Remove, ItemStep("Mail"))
    ]
    assert _names(change.payload) == ["Web"]


def test_a_rule_the_vco_changed_is_deleted_when_the_after_leaves_it_out() -> None:
    before = _rules({"Web": {"match": {"dscp": 10}}, "Mail": {"match": {"dscp": 10}}})
    now = _changed(_applied(before, qos(rule("Web"), rule("Mail"))), "Mail", dscp=20)
    change = _qos(before, _rules({"Web": {"match": {"dscp": 10}}}), now)
    assert change.clashes == ()
    assert _names(change.payload) == ["Web"]


def _dual_rule(inside: str) -> dict[str, Json]:
    return {
        "srcInsideCidrIp": inside,
        "srcInsideCidrPrefix": 24,
        "srcOutsideCidrIp": "10.9.0.0",
        "srcOutsideCidrPrefix": 24,
        "destInsideCidrIp": "",
        "destInsideCidrPrefix": -1,
        "destOutsideCidrIp": "",
        "destOutsideCidrPrefix": -1,
    }


def test_dual_rules_a_document_leaves_out_send_no_move_it_does_not_hold() -> None:
    descriptor: Json = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}

    def settings(*inside: str) -> Json:
        rules = cast("Json", [_dual_rule(ip) for ip in inside])
        return {"segments": [{"segment": descriptor, "nat": {"dualRules": rules}}]}

    before = settings("10.0.0.0", "10.1.0.0")
    stored = settings("10.0.0.0", "10.1.0.0", "10.2.0.0")
    ctx = Context(Scope("profile", "deviceSettings"), names=LOOKUP)
    case: ThreeWayCase = (DEVICE, ctx, before, {}, stored, True)
    change = _three_way(case)
    assert change.clashes == ()
    left, _ = _unheld_and_unnamed(case, change.payload)
    payload = cast("dict[str, Any]", change.payload)
    assert payload["segments"][0]["nat"]["dualRules"] == [_dual_rule("10.2.0.0")]
    assert left == []


@pytest.mark.parametrize(
    "stored_rules",
    [("10.2.0.0", "10.0.0.0", "10.1.0.0"), ("10.0.0.0", "10.3.0.0", "10.2.0.0")],
)
def test_releasing_nat_dual_rules_does_not_clear_concurrent_changes(
    stored_rules: tuple[str, ...],
) -> None:
    descriptor: Json = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}

    def settings(*addresses: str) -> Json:
        return {
            "segments": [
                {
                    "segment": descriptor,
                    "nat": {"dualRules": [_dual_rule(ip) for ip in addresses]},
                }
            ]
        }

    before = settings("10.0.0.0", "10.1.0.0")
    stored = settings(*stored_rules)
    ctx = Context(Scope("profile", "deviceSettings"), names=LOOKUP)
    change = _three_way((DEVICE, ctx, before, {}, stored, True))
    assert change.clashes
    assert change.payload == stored


def test_a_field_under_an_object_the_vco_stored_as_a_list_clashes() -> None:
    ctx = Context(Scope("edge", "deviceSettings"))
    service: Json = {"service": "00000000-0000-0000-0000-000000000000"}
    ref: Json = {"ref": "deviceSettings:segment:netflowFilters"}
    before: Json = {"segments": {'"1"': {"dns": {"primaryProvider": service}}}}
    after: Json = {
        "segments": {'"1"': {"dns": {"primaryProvider": {**service, **ref}}}}
    }
    dns: Json = {
        "primaryProvider": [],
        "backupProvider": {},
        "privateProviders": {},
        "override": True,
    }
    now: Json = {"segments": [{"segment": {"name": "1"}, "dns": dns}]}
    change = three_way(DEVICE, before, after, now, ctx=ctx)
    assert [clash.path.steps[-1] for clash in change.clashes] == [FieldStep("ref")]
    assert change.clashes[0].stored == []


def test_a_large_edge_left_out_check_matches_the_pairwise_answer() -> None:
    def path(*parts: int) -> Path:
        return Path(tuple(ItemStep(f"k{part}") for part in parts))

    stating_paths = {path(i // 50, i % 50) for i in range(2000)}
    stating_paths |= {path(100 + i) for i in range(50)}
    held_paths = {path(i // 50, i % 50) for i in range(0, 4000, 2)}
    held_paths |= {path(100 + i, 7) for i in range(50)}
    held_paths |= {path(i // 50, i % 50, 9) for i in range(1000)}
    held_paths |= {path(500 + i, i) for i in range(500)}
    held_paths |= {path(), path(0)}
    held = StatedPlaces(places=frozenset(held_paths))
    stating = StatedPlaces(places=frozenset(stating_paths))
    expected = {
        p
        for p in held.owned
        if not any(p.steps[: len(at.steps)] == at.steps for at in stating.owned)
    }
    left_out = set(change_module._left_out(held, stating))  # pyright: ignore[reportPrivateUsage] (the check under test)
    assert left_out == expected
    assert path(0, 0, 9) not in left_out
    assert path(500, 0) in left_out
    assert len(held.owned) >= 2000
    assert len(stating.owned) >= 2000
