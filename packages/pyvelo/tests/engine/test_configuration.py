import time
import uuid
from collections.abc import Mapping
from dataclasses import replace
from typing import Any, Final

import pytest
from hub_helpers import CLUSTER, HUB_A, HUB_B, MEMBER, ds_with_vpn, hub_row
from pydantic import MISSING
from pyvelo.client.models.configuration.device_settings.root import EdgeVnfRef
from pyvelo.client.models.configuration.device_settings.segment import (
    CssProviderRef,
    EdgeToEdgeHub,
    SegmentVpn,
)
from pyvelo.client.models.configuration.profile_segments import segment_template
from pyvelo.core.base import VcoModel
from pyvelo.engine.annotations import RefersTo
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.contracts import CallStep, ModuleStep
from pyvelo.engine.diff import diff
from pyvelo.engine.document import document
from pyvelo.engine.facts import ClusterFact, EdgeFact, Facts, SegmentFact, ServiceFact
from pyvelo.engine.findings import Finding, refusals
from pyvelo.engine.json import Json
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import Context
from pyvelo.engine.repairs import stored_repairs
from pyvelo.engine.roles import RoleKey
from pyvelo.engine.schedule import Plan
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from segment_helpers import GLOBAL, GUEST, Segment, ds_entry, firewall_entry, qos_entry

CONFIG: Final = 100
OTHER: Final = 200
IDS: Final = {"deviceSettings": 10, "QOS": 11, "firewall": 12}
FW_RULE: Final = "99999999-9999-4999-8999-999999999999"
FACTS: Final = Facts(
    segments={
        GLOBAL[0]: SegmentFact(GLOBAL[3], GLOBAL[1], GLOBAL[2]),
        GUEST[0]: SegmentFact(GUEST[3], GUEST[1], GUEST[2]),
    },
    edges={HUB_A.logical_id: EdgeFact(HUB_A.id, HUB_A.name, profile=OTHER)},
    profile_segments={OTHER: frozenset({GLOBAL[0], GUEST[0]})},
)
CTX: Final = Context(route_services=FACTS)


def fw(segment: Segment) -> dict[str, Any]:
    return firewall_entry(segment, rule_logical_id=FW_RULE)


def units_of(stored: Mapping[str, Json]) -> dict[str, Unit]:
    return {
        module: Unit(module, IDS[module], 5, data, {})
        for module, data in stored.items()
    }


def profile_of(*segments: Segment) -> dict[str, Json]:
    return {
        "deviceSettings": {"segments": [ds_entry(s) for s in segments]},
        "QOS": {"segments": [qos_entry(s) for s in segments]},
        "firewall": {"segments": [fw(s) for s in segments]},
    }


def plan(
    stored: Mapping[str, Json],
    documents: Mapping[str, Json],
    *,
    kind: Any = "profile",
    profile: Mapping[str, Json] | None = None,
) -> Plan:
    return plan_configuration(
        kind, CONFIG, units_of(stored), documents, FACTS, CTX, profile=profile
    )


def names_of(data: Any) -> list[str]:
    return [entry["segment"]["name"] for entry in data["segments"]]


def flat(found: Plan) -> list[Any]:
    return [step for each in found.rounds for step in each]


def modules_of(found: Plan) -> list[str]:
    return [
        step.module if isinstance(step, ModuleStep) else step.method
        for step in flat(found)
    ]


def outbound_logged(segment: str) -> Json:
    return {"segments": {segment: {"outbound": {"#0": {"logging_enabled": True}}}}}


def test_an_edge_plan_writes_each_changed_module_once() -> None:
    stored = profile_of(GLOBAL)
    edge = {"QOS": stored["QOS"], "firewall": stored["firewall"]}
    documents: dict[str, Json] = {
        "QOS": {"segments": {GLOBAL[1]: {"rules": {}}}},
        "firewall": outbound_logged(GLOBAL[1]),
    }
    found = plan(edge, documents, kind="edge", profile=stored)
    assert refusals(found.findings) == ()
    assert modules_of(found) == ["firewall"]
    (step,) = flat(found)
    assert step.id == IDS["firewall"]
    assert step.version == 5
    data = step.data
    assert isinstance(data, dict)
    rule = data["segments"][0]["outbound"][0]
    assert rule["loggingEnabled"] is True


def test_written_ntp_takeover_sends_the_explicit_false_from_the_original_plan() -> None:
    module = "deviceSettings"
    root, scope = schema_of(MODULE_ROOTS[module]), Scope("edge", module)
    edge: Json = {"vendorExtension": {"revision": 1}}
    servers: list[Json] = [{"server": "profile.example"}]
    profile: dict[str, Json] = {
        module: {"ntp": {"override": True, "enabled": True, "servers": servers}}
    }
    expected: Json = {
        **edge,
        "ntp": {"override": True, "enabled": False, "servers": servers},
    }
    stored: dict[str, Json] = {module: edge}
    intent: Json = {"ntp": {"enabled": False}}
    written = document(root, diff(root, edge, expected, scope), edge, scope)
    for statement in [intent, written]:
        found = plan(stored, {module: statement}, kind="edge", profile=profile)
        assert not refusals(found.findings)
        assert modules_of(found) == [module]
        (step,) = flat(found)
        assert step.data == expected


def test_a_profile_plan_adds_the_segment_to_all_three_modules() -> None:
    stored = profile_of(GLOBAL)
    documents: dict[str, Json] = {
        "deviceSettings": {
            "segments": {GUEST[1]: {"_op": "add", **_python(ds_entry(GUEST))}}
        }
    }
    found = plan(stored, documents)
    assert refusals(found.findings) == ()
    assert modules_of(found) == ["deviceSettings", "QOS", "firewall"]
    (only,) = found.rounds
    for step in only:
        assert isinstance(step, ModuleStep)
        assert names_of(step.data) == [GLOBAL[1], GUEST[1]], step.module


def _python(entry: dict[str, Any]) -> dict[str, Any]:
    descriptor = entry["segment"]
    return {
        "segment": {
            "segment_id": descriptor["segmentId"],
            "name": descriptor["name"],
            "type": descriptor["type"],
            "segment_logical_id": descriptor["segmentLogicalId"],
        }
    }


def test_a_refused_document_plans_nothing_and_says_why() -> None:
    stored = profile_of(GLOBAL)
    documents: dict[str, Json] = {
        "firewall": outbound_logged(GLOBAL[1]),
        "QOS": {"segments": {GLOBAL[1]: {"no_such_key": 1}}},
    }
    found = plan(stored, documents)
    assert found.rounds == ()
    (refused,) = refusals(found.findings)
    assert (refused.unit, refused.path, refused.rule, refused.data) == (
        Path((FieldStep("QOS"),)),
        Path((FieldStep("segments"), ItemStep(GLOBAL[1]), FieldStep("no_such_key"))),
        "unknown_key",
        {},
    )


def test_a_document_for_a_module_that_does_not_exist_is_refused() -> None:
    stored = profile_of(GLOBAL)
    documents: dict[str, Json] = {
        "qos": {"segments": {GLOBAL[1]: {"rules": {}}}},
        "firewall": outbound_logged(GLOBAL[1]),
    }
    found = plan(stored, documents)
    assert found.rounds == ()
    assert [(f.unit, f.path, f.rule, f.data) for f in refusals(found.findings)] == [
        (Path((FieldStep("qos"),)), Path(()), "unknown_module", {"module": "qos"})
    ]


def hub_added(hub: Any) -> Json:
    return {
        "vpn": {
            "enabled": True,
            "hub_edges": {
                "enabled": True,
                "vpn_hubs": {
                    hub.logical_id: {
                        "_op": "add",
                        "name": hub.name,
                        "type": "edgeHub",
                    }
                },
            },
        }
    }


def test_a_hub_added_with_its_segment_is_enabled_before_its_list_is_written() -> None:
    stored = profile_of(GLOBAL)
    stored["deviceSettings"] = {"segments": [ds_with_vpn(GLOBAL)]}
    added = hub_added(HUB_A)
    assert isinstance(added, dict)
    body = {"_op": "add", **_python(ds_with_vpn(GUEST)), **added}
    documents: dict[str, Json] = {"deviceSettings": {"segments": {GUEST[1]: body}}}
    found = plan(stored, documents)
    assert refusals(found.findings) == ()
    first, second, third = found.rounds
    assert [s.module for s in first if isinstance(s, ModuleStep)] == [
        "deviceSettings",
        "QOS",
        "firewall",
    ]
    (call,) = second
    assert isinstance(call, CallStep)
    assert call.key == RoleKey(HUB_A.logical_id, CONFIG, GUEST[0], "hub")
    (written,) = third
    assert isinstance(written, ModuleStep)
    assert written.module == "deviceSettings"
    assert written.refs is not None
    assert len(written.refs["deviceSettings:vpn:edgeHub"]) == 1  # pyright: ignore[reportArgumentType] (refs values are Json, a list here)


def test_a_plan_with_a_cycle_keeps_its_refusal() -> None:
    stored = profile_of(GLOBAL)
    stored["deviceSettings"] = {"segments": [ds_with_vpn(GLOBAL)]}
    documents: dict[str, Json] = {
        "deviceSettings": {"segments": {GLOBAL[1]: hub_added(HUB_A)}}
    }
    facts = Facts(segments=FACTS.segments, edges=FACTS.edges)
    found = plan_configuration(
        "profile", CONFIG, units_of(stored), documents, facts, CTX
    )
    assert refusals(found.findings)
    assert {f.rule for f in refusals(found.findings)} == {"cycle"}


def _rule(index: int) -> dict[str, Any]:
    rule = segment_template("QOS")["rules"][0]
    rule["name"] = f"rule-{index}"
    rule["ruleLogicalId"] = f"{index:08d}-0000-4000-8000-000000000000"
    return rule


@pytest.mark.slow
def test_a_large_profile_plans_in_seconds() -> None:
    many = _segments(50)
    qos: dict[str, Any] = {"segments": [qos_entry(s) for s in many]}
    qos["segments"][0]["rules"] = [_rule(i) for i in range(1000)]
    stored: dict[str, Json] = {
        "deviceSettings": {"segments": [ds_entry(s) for s in many]},
        "QOS": qos,
        "firewall": {"segments": [fw(s) for s in many]},
    }
    facts = Facts(
        segments={s[0]: SegmentFact(s[3], s[1], s[2]) for s in many},
        edges=FACTS.edges,
    )
    documents: dict[str, Json] = {
        "QOS": {
            "segments": {GLOBAL[1]: {"rules": {"rule-500": {"match": {"dscp": 5}}}}}
        },
        "firewall": outbound_logged(GLOBAL[1]),
    }
    small: dict[str, Json] = {
        "deviceSettings": {"segments": [ds_entry(many[0])]},
        "QOS": {"segments": [qos_entry(many[0])]},
        "firewall": {"segments": [fw(many[0])]},
    }
    plan_configuration("profile", CONFIG, units_of(small), documents, facts, CTX)
    units = units_of(stored)
    start = time.perf_counter()
    found = plan_configuration("profile", CONFIG, units, documents, facts, CTX)
    took = time.perf_counter() - start
    assert refusals(found.findings) == ()
    assert modules_of(found) == ["QOS", "firewall"]
    assert took < 5


def _segments(count: int) -> list[Segment]:
    made: list[Segment] = [GLOBAL]
    for number in range(1, count):
        logical = f"{number:08d}-1111-4111-8111-111111111111"
        made.append((number + 10, f"Segment-{number}", logical, 5000 + number))
    return made


def test_a_module_the_edge_lacks_is_inserted_with_the_profiles_segment_order() -> None:
    stored = profile_of(GLOBAL, GUEST)
    units = {
        "QOS": Unit("QOS", IDS["QOS"], 5, stored["QOS"], {}),
        "firewall": Unit("firewall", None, None, {}, {}),
    }
    rule: Json = {"_op": "add", "action": {"allow_or_deny": "deny"}, "match": {}}
    documents: dict[str, Json] = {
        "firewall": {"segments": {GUEST[1]: {"outbound": {"tmp": rule}}}}
    }
    found = plan_configuration(
        "edge", CONFIG, units, documents, FACTS, CTX, profile=stored
    )
    assert refusals(found.findings) == ()
    (step,) = flat(found)
    assert step.insert
    assert names_of(step.data) == [GLOBAL[1], GUEST[1]]
    assert [r["name"] for r in step.data["segments"][1]["outbound"]] == ["tmp"]


_MADE: Final[dict[str, tuple[type[VcoModel], Json, tuple[str | int, ...]]]] = {
    "css provider": (
        CssProviderRef,
        {"segments": {GLOBAL[1]: {"css": {"provider": {"logical_id": ""}}}}},
        ("segments", 0, "css", "provider"),
    ),
    "vpn": (
        SegmentVpn,
        {"segments": {GLOBAL[1]: {"vpn": {"conditional_backhaul": True}}}},
        ("segments", 0, "vpn"),
    ),
    "hub list": (
        EdgeToEdgeHub,
        {"segments": {GLOBAL[1]: hub_added(HUB_A)}},
        ("segments", 0, "vpn", "edgeToEdgeHub"),
    ),
    "vnf edge": (
        EdgeVnfRef,
        {"vnfs": {"edge": {"logical_id": FW_RULE}}},
        ("vnfs", "edge"),
    ),
}


@pytest.mark.parametrize("made", list(_MADE))
def test_an_object_made_where_nothing_is_stored_carries_its_ref_name(
    made: str,
) -> None:
    model, document, at = _MADE[made]
    entry = ds_entry(GLOBAL)
    entry["css"] = {}
    if model is SegmentVpn:
        del entry["vpn"]
    if model is EdgeToEdgeHub:
        entry["vpn"] = {"enabled": True}
    stored = profile_of(GLOBAL)
    stored["deviceSettings"] = {"segments": [entry]}
    found = plan(stored, {"deviceSettings": document})
    assert refusals(found.findings) == ()
    held: Any = flat(found)[-1].data
    for key in at:
        held = held[key]
    assert held["ref"] == model.model_fields["ref"].default


DNS_A: Final = "d0d0d0d0-d0d0-4d0d-8d0d-d0d0d0d0d0d0"
PRIMARY: Final = "deviceSettings:dns:primaryProvider"


@pytest.mark.parametrize("stub", [{"ref": PRIMARY}, {}], ids=["named", "empty"])
def test_a_provider_set_on_its_stored_stub_writes_its_row_and_names_it(
    stub: dict[str, Json],
) -> None:
    stored = profile_of(GLOBAL)
    settings = stored["deviceSettings"]
    assert isinstance(settings, dict)
    segments = settings["segments"]
    assert isinstance(segments, list)
    entry = segments[0]
    assert isinstance(entry, dict)
    entry["dns"] = {"primaryProvider": stub}
    facts = Facts(segments=FACTS.segments, services={DNS_A: ServiceFact(701, "dns")})
    documents: dict[str, Json] = {
        "deviceSettings": {
            "segments": {GLOBAL[1]: {"dns": {"primary_provider": {"service": DNS_A}}}}
        }
    }
    found = plan_configuration(
        "profile",
        CONFIG,
        units_of(stored),
        documents,
        facts,
        Context(route_services=facts),
    )
    assert refusals(found.findings) == ()
    (step,) = flat(found)
    assert (step.module, step.version) == ("deviceSettings", 5)
    assert step.data["segments"][0]["dns"] == {"primaryProvider": {"ref": PRIMARY}}
    assert step.refs is not None
    (row,) = step.refs[PRIMARY]
    assert (row["enterpriseObjectId"], row["segmentObjectId"]) == (701, GLOBAL[3])


def test_a_stored_hub_list_holding_a_cluster_member_warns_and_saves() -> None:
    stored = profile_of(GLOBAL)
    stored["deviceSettings"] = {"segments": [ds_with_vpn(GLOBAL, hubs=(MEMBER,))]}
    member = EdgeFact(MEMBER.id, MEMBER.name, profile=OTHER, cluster=CLUSTER.logical_id)
    facts = Facts(
        segments=FACTS.segments,
        edges={MEMBER.logical_id: member},
        clusters={CLUSTER.logical_id: ClusterFact(CLUSTER.id, CLUSTER.name)},
        profile_segments=FACTS.profile_segments,
    )
    documents: dict[str, Json] = {
        "deviceSettings": {
            "segments": {GLOBAL[1]: {"vpn": {"conditional_backhaul": True}}}
        }
    }
    found = plan_configuration(
        "profile",
        CONFIG,
        units_of(stored),
        documents,
        facts,
        Context(route_services=facts),
    )
    assert refusals(found.findings) == ()
    assert modules_of(found) == ["deviceSettings"]
    (warned,) = [f for f in found.findings if f.rule == "hub_in_cluster"]
    listed = (FieldStep("vpn"), FieldStep("edgeToEdgeHub"), FieldStep("vpnHubs"))
    assert (warned.unit, warned.path, warned.severity, warned.data) == (
        Path((FieldStep("deviceSettings"),)),
        Path(
            (
                FieldStep("segments"),
                ItemStep(GLOBAL[1]),
                *listed,
                ItemStep(MEMBER.logical_id),
            )
        ),
        "warning",
        {"hub": MEMBER.logical_id, "name": MEMBER.name, "cluster": CLUSTER.logical_id},
    )


BACKUP: Final = "deviceSettings:dns:backupProvider"


def test_a_new_segment_with_empty_provider_stubs_names_no_row() -> None:
    stored = profile_of(GLOBAL)
    settings = stored["deviceSettings"]
    assert isinstance(settings, dict)
    segments = settings["segments"]
    assert isinstance(segments, list)
    entry = segments[0]
    assert isinstance(entry, dict)
    entry["dns"] = {
        "primaryProvider": {"ref": PRIMARY},
        "backupProvider": {},
        "privateProviders": {},
    }
    row: Json = {
        "enterpriseObjectId": 701,
        "segmentObjectId": GLOBAL[3],
        "configurationId": CONFIG,
        "moduleId": IDS["deviceSettings"],
        "ref": PRIMARY,
        "logicalId": DNS_A,
        "data": {},
    }
    units = units_of(stored)
    units["deviceSettings"] = Unit(
        "deviceSettings", IDS["deviceSettings"], 5, settings, {PRIMARY: [row]}
    )
    facts = Facts(segments=FACTS.segments, services={DNS_A: ServiceFact(701, "dns")})
    body: Json = {
        "_op": "add",
        **_python(ds_entry(GUEST)),
        "dns": {"primary_provider": {}, "backup_provider": {}, "private_providers": {}},
    }
    documents: dict[str, Json] = {"deviceSettings": {"segments": {GUEST[1]: body}}}
    found = plan_configuration(
        "profile", CONFIG, units, documents, facts, Context(route_services=facts)
    )
    assert refusals(found.findings) == ()
    written = next(s for s in flat(found) if s.module == "deviceSettings")
    assert written.data["segments"][1]["dns"] == {
        "primaryProvider": {},
        "backupProvider": {},
        "privateProviders": {},
    }


HUB_KEY: Final = RoleKey(HUB_A.logical_id, CONFIG, GLOBAL[0], "hub")
BRANCH: Final = 34


def _hub_removed(in_use: Any) -> Plan:
    stored = profile_of(GLOBAL)
    stored["deviceSettings"] = {"segments": [ds_with_vpn(GLOBAL, hubs=(HUB_A,))]}
    role: Json = {
        "hub": HUB_A.logical_id,
        "kind": "edge",
        "name": HUB_A.name,
        "configurationId": CONFIG,
        "segmentId": GLOBAL[0],
        "segmentObjectId": GLOBAL[3],
        "role": "hub",
        "targetId": HUB_A.id,
    }
    facts = Facts(
        segments=FACTS.segments,
        edges=FACTS.edges,
        profile_segments=FACTS.profile_segments,
        hub_users={(GLOBAL[3], HUB_A.logical_id): (BRANCH,)},
    )
    gone: Json = {HUB_A.logical_id: {"_op": "delete"}}
    documents: dict[str, Json] = {
        "deviceSettings": {
            "segments": {
                GLOBAL[1]: {"vpn": {"hub_edges": {"enabled": False, "vpn_hubs": gone}}}
            }
        }
    }
    return plan_configuration(
        "profile",
        CONFIG,
        units_of(stored),
        documents,
        facts,
        Context(route_services=facts),
        stored_roles={HUB_KEY: role},
        in_use=in_use,
    )


@pytest.mark.parametrize(
    ("in_use", "severity"), [("refuse", "refusal"), ("warn", "warning")]
)
def test_a_hub_disabled_while_edges_use_it_is_refused_or_warned(
    in_use: str, severity: str
) -> None:
    found = _hub_removed(in_use)
    (used,) = [f for f in found.findings if f.rule == "hub_in_use"]
    assert (used.unit, used.path, used.severity, used.data) == (
        Path((FieldStep("hub_roles"),)),
        Path((ItemStep((HUB_A.logical_id, CONFIG, GLOBAL[0], "hub")),)),
        severity,
        {"hub": HUB_A.logical_id, "segment_id": GLOBAL[0], "edges": [BRANCH]},
    )
    if in_use == "refuse":
        assert found.rounds == ()
    else:
        assert refusals(found.findings) == ()
        calls = [s for s in flat(found) if isinstance(s, CallStep)]
        assert [(c.key, c.enable) for c in calls] == [(HUB_KEY, False)]


HUB_ROWS: Final = "deviceSettings:vpn:edgeHub"
BACKHAUL_ON: Final[Json] = {
    "deviceSettings": {"segments": {GLOBAL[1]: {"vpn": {"conditional_backhaul": True}}}}
}


def _row_of(hub: Any) -> Json:
    service = 600 + hub.id
    return hub_row(
        hub,
        service_id=service,
        service_logical_id=str(uuid.UUID(int=service)),
        segment=GLOBAL,
        configuration_id=CONFIG,
        module_id=IDS["deviceSettings"],
    )


def _role_of(hub: Any) -> Json:
    return {
        "hub": hub.logical_id,
        "kind": "edge",
        "name": hub.name,
        "configurationId": CONFIG,
        "segmentId": GLOBAL[0],
        "segmentObjectId": GLOBAL[3],
        "role": "hub",
        "targetId": hub.id,
    }


def _settings_plan(
    listed: tuple[Any, ...],
    refs: Mapping[str, Json],
    documents: Mapping[str, Json],
    roles: Mapping[RoleKey, Json] | None = None,
    bridges: tuple[Any, ...] = (),
) -> Plan:
    settings: Json = {"segments": [ds_with_vpn(GLOBAL, hubs=listed, bridges=bridges)]}
    units = {
        "deviceSettings": Unit(
            "deviceSettings", IDS["deviceSettings"], 5, settings, refs
        )
    }
    facts = Facts(
        segments=FACTS.segments,
        edges={
            hub.logical_id: EdgeFact(hub.id, hub.name, profile=OTHER)
            for hub in (HUB_A, HUB_B)
        },
        profile_segments=FACTS.profile_segments,
    )
    return plan_configuration(
        "profile",
        CONFIG,
        units,
        documents,
        facts,
        Context(route_services=facts),
        stored_roles=roles or {},
    )


def _settings_written(found: Plan) -> ModuleStep:
    assert refusals(found.findings) == ()
    (written,) = [s for s in flat(found) if isinstance(s, ModuleStep)]
    assert written.module == "deviceSettings"
    return written


def test_a_hub_row_no_list_holds_is_sent_as_read() -> None:
    held = [_row_of(HUB_A)]
    found = _settings_plan((), {HUB_ROWS: held}, BACKHAUL_ON)
    written = _settings_written(found)
    assert written.refs is not None
    assert written.refs[HUB_ROWS] == held


def test_a_listed_hub_with_no_row_and_no_role_gets_no_row() -> None:
    found = _settings_plan((HUB_A,), {}, BACKHAUL_ON)
    written = _settings_written(found)
    assert [s for s in flat(found) if isinstance(s, CallStep)] == []
    assert written.refs is not None
    assert HUB_ROWS not in written.refs


def test_an_added_hubs_row_carries_the_roles_it_already_holds() -> None:
    bridge = RoleKey(HUB_A.logical_id, CONFIG, GLOBAL[0], "bridge")
    documents: Json = {"deviceSettings": {"segments": {GLOBAL[1]: hub_added(HUB_A)}}}
    assert isinstance(documents, dict)
    found = _settings_plan((), {}, documents, {bridge: _role_of(HUB_A)}, (HUB_A,))
    written = _settings_written(found)
    assert written.refs is not None
    rows: Any = written.refs[HUB_ROWS]
    (row,) = rows
    assert row["data"]["roles"] == {
        "edgeHub": True,
        "edgeToEdgeBridge": True,
        "backHaulEdge": False,
    }


def test_a_disabled_hub_drops_its_row_and_keeps_the_others() -> None:
    gone: Json = {HUB_A.logical_id: {"_op": "delete"}}
    documents: Json = {
        "deviceSettings": {
            "segments": {GLOBAL[1]: {"vpn": {"hub_edges": {"vpn_hubs": gone}}}}
        }
    }
    assert isinstance(documents, dict)
    roles = {
        RoleKey(hub.logical_id, CONFIG, GLOBAL[0], "hub"): _role_of(hub)
        for hub in (HUB_A, HUB_B)
    }
    found = _settings_plan(
        (HUB_A, HUB_B),
        {HUB_ROWS: [_row_of(HUB_A), _row_of(HUB_B)]},
        documents,
        roles,
    )
    calls = [s for s in flat(found) if isinstance(s, CallStep)]
    assert [(c.key, c.enable) for c in calls] == [
        (RoleKey(HUB_A.logical_id, CONFIG, GLOBAL[0], "hub"), False)
    ]
    written = _settings_written(found)
    assert written.refs is not None
    assert written.refs[HUB_ROWS] == [_row_of(HUB_B)]


def test_only_a_profile_qos_repair_is_given_the_segments_conditional_backhaul(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    given: list[tuple[str, str | None, Any]] = []

    def recorded(*args: Any, **kwargs: Any) -> Any:
        scope = args[2]
        given.append((scope.layer, scope.module, kwargs.get("conditional_backhaul")))
        return stored_repairs(*args, **kwargs)

    monkeypatch.setattr("pyvelo.engine.configuration.stored_repairs", recorded)
    settings = ds_with_vpn(GLOBAL)
    settings["vpn"]["conditionalBackhaul"] = True
    stored = profile_of(GLOBAL)
    stored["deviceSettings"] = {"segments": [settings]}
    stored["QOS"] = {"segments": [qos_entry(GLOBAL, rules=[_rule(0)])]}
    documents: dict[str, Json] = {
        "QOS": {"segments": {GLOBAL[1]: {"rules": {"rule-0": {"match": {"dscp": 5}}}}}},
        "firewall": outbound_logged(GLOBAL[1]),
    }
    _ = plan(stored, documents)
    _ = plan(stored, documents, kind="edge", profile=profile_of(GLOBAL))
    assert given == [
        ("profile", "QOS", {GLOBAL[0]: True}),
        ("profile", "firewall", None),
        ("edge", "QOS", None),
        ("edge", "firewall", None),
    ]


QOS_ROOT: Final = schema_of(MODULE_ROOTS["QOS"])
DEFAULT_NAMES: Final = [
    "Default-Internet-UDP",
    "Default-Internet-Other",
    "Default-Any-UDP",
    "Default-Any-Other",
]


def _qos_with_defaults(held: Any) -> dict[str, Json]:
    return {"segments": [qos_entry(GLOBAL, defaults=held, rules=[_rule(0)])]}


def _qos_written(found: Plan) -> dict[str, Any]:
    (step,) = [s for s in flat(found) if isinstance(s, ModuleStep)]
    assert step.module == "QOS"
    data: Any = step.data
    return data["segments"][0]


RULE_CHANGED: Final[Json] = {
    "segments": {GLOBAL[1]: {"rules": {"rule-0": {"match": {"dscp": 5}}}}}
}


@pytest.mark.parametrize("held", [MISSING, None], ids=["absent", "null"])
def test_a_profile_qos_segment_with_no_defaults_gets_all_four(held: Any) -> None:
    stored = profile_of(GLOBAL)
    stored["QOS"] = _qos_with_defaults(held)

    repairs = stored_repairs(QOS_ROOT, stored["QOS"], Scope("profile", "QOS"))
    found = plan(stored, {"QOS": RULE_CHANGED})

    assert [(r.kind, r.path, r.reason) for r in repairs] == [
        (
            "defaults_missing",
            Path((FieldStep("segments"), ItemStep(GLOBAL[1]), FieldStep("defaults"))),
            {"missing": DEFAULT_NAMES},
        )
    ]
    assert refusals(found.findings) == ()
    assert [d["name"] for d in _qos_written(found)["defaults"]] == DEFAULT_NAMES


def test_an_edge_qos_segment_with_no_defaults_is_not_repaired() -> None:
    edge = {"QOS": _qos_with_defaults(MISSING)}

    repairs = stored_repairs(QOS_ROOT, edge["QOS"], Scope("edge", "QOS"))
    found = plan(edge, {"QOS": RULE_CHANGED}, kind="edge", profile=profile_of(GLOBAL))

    assert repairs == ()
    assert refusals(found.findings) == ()
    assert "defaults" not in _qos_written(found)


def test_a_document_removing_a_default_is_refused() -> None:
    stored = profile_of(GLOBAL)
    removed: Json = {
        "segments": {GLOBAL[1]: {"defaults": {DEFAULT_NAMES[3]: {"_op": "delete"}}}}
    }

    found = plan(stored, {"QOS": removed})

    assert found.rounds == ()
    assert [(f.rule, f.unit, f.path, f.data) for f in refusals(found.findings)] == [
        (
            "fixed_list_item_removed",
            Path((FieldStep("QOS"),)),
            Path((FieldStep("segments"), ItemStep(GLOBAL[1]), FieldStep("defaults"))),
            {"key": DEFAULT_NAMES[3]},
        )
    ]


CSS: Final = "deviceSettings:css:provider"
CSS_WEST: Final = "c5c5c5c5-c5c5-4c5c-8c5c-c5c5c5c5c5c5"


def test_clearing_a_css_provider_clears_its_row_and_keeps_its_stub() -> None:
    entry = ds_entry(GLOBAL)
    entry["css"] = {"provider": {"logicalId": CSS_WEST, "ref": CSS}}
    stored = profile_of(GLOBAL)
    stored["deviceSettings"] = {"segments": [entry]}
    row: Json = {
        "enterpriseObjectId": 710,
        "segmentObjectId": GLOBAL[3],
        "configurationId": CONFIG,
        "moduleId": IDS["deviceSettings"],
        "ref": CSS,
        "logicalId": CSS_WEST,
        "data": {},
    }
    units = units_of(stored)
    units["deviceSettings"] = Unit(
        "deviceSettings", IDS["deviceSettings"], 5, stored["deviceSettings"], {CSS: row}
    )
    facts = Facts(
        segments=FACTS.segments,
        services={CSS_WEST: ServiceFact(710, "cloudSecurityService")},
    )
    documents: dict[str, Json] = {
        "deviceSettings": {
            "segments": {GLOBAL[1]: {"css": {"provider": {"logical_id": ""}}}}
        }
    }
    found = plan_configuration(
        "profile", CONFIG, units, documents, facts, Context(route_services=facts)
    )
    assert refusals(found.findings) == ()
    (step,) = flat(found)
    assert step.data["segments"][0]["css"] == {
        "provider": {"logicalId": "", "ref": CSS}
    }
    assert step.refs is not None
    assert CSS not in step.refs


_DENY: Final[dict[str, Any]] = {
    "_op": "add",
    "action": {"allow_or_deny": "deny"},
    "match": {},
}
_GUEST_ENTRY: Final[dict[str, Json]] = {
    "firewall": {"segments": {GUEST[1]: {"outbound": {"tmp": _DENY}}}},
    "QOS": {"segments": {GUEST[1]: {"rules": {}}}},
}


def _unassigned(module: str) -> Finding:
    return Finding(
        Path((FieldStep(module),)),
        Path((FieldStep("segments"), ItemStep(GUEST[1]))),
        "reference_unknown",
        "refusal",
        {"set": "segment_name", "value": GUEST[1]},
    )


@pytest.mark.parametrize("module", ["QOS", "firewall"])
@pytest.mark.parametrize("kind", ["edge", "profile"])
def test_an_entry_for_a_segment_the_profile_lacks_is_refused(
    kind: str, module: str
) -> None:
    stored = profile_of(GLOBAL)
    held = stored if kind == "profile" else {module: stored[module]}
    documents = {module: _GUEST_ENTRY[module]}
    found = plan(
        held, documents, kind=kind, profile=None if kind == "profile" else stored
    )
    assert refusals(found.findings) == (_unassigned(module),)
    assert found.rounds == ()


def test_a_segment_added_with_its_firewall_entry_writes_device_settings_first() -> None:
    stored = profile_of(GLOBAL)
    added = {"_op": "add", **_python(ds_entry(GUEST))}
    documents: dict[str, Json] = {
        "deviceSettings": {"segments": {GUEST[1]: added}},
        "firewall": _GUEST_ENTRY["firewall"],
    }
    found = plan(stored, documents)
    assert refusals(found.findings) == ()
    assert modules_of(found) == ["deviceSettings", "QOS", "firewall"]
    assert found.must_precede == (((0, 1), (0, 2)),)
    written = flat(found)[2]
    assert isinstance(written, ModuleStep)
    data: Any = written.data
    guest = data["segments"][1]
    assert names_of(data) == [GLOBAL[1], GUEST[1]]
    assert guest["segment"] == ds_entry(GUEST)["segment"]
    assert [r["name"] for r in guest["outbound"]] == ["tmp"]


def test_a_segment_removed_from_device_settings_with_entries_left_is_refused() -> None:
    stored = profile_of(GLOBAL, GUEST)
    documents: dict[str, Json] = {
        "deviceSettings": {"segments": {GUEST[1]: {"_op": "delete"}}}
    }
    found = refusals(plan(stored, documents).findings)
    assert _unassigned("QOS") in found
    assert _unassigned("firewall") in found


@pytest.mark.parametrize("module", ["QOS", "firewall"])
def test_a_segment_entry_declares_its_stated_unknown_segment_refused(
    module: str,
) -> None:
    field = schema_of(MODULE_ROOTS[module]).by_key("segments")
    assert field is not None
    refers = field.annotation(RefersTo)
    assert refers is not None
    assert refers.refused_if_stated


def test_a_stored_entry_for_an_unassigned_segment_only_warns() -> None:
    stored = profile_of(GLOBAL)
    stored["firewall"] = profile_of(GLOBAL, GUEST)["firewall"]
    found = plan(stored, {"firewall": outbound_logged(GLOBAL[1])})
    assert refusals(found.findings) == ()
    assert replace(_unassigned("firewall"), severity="warning") in found.findings
    assert modules_of(found) == ["firewall"]


@pytest.mark.parametrize("module", ["QOS", "firewall"])
def test_a_stored_entry_for_an_unassigned_segment_a_document_edits_is_refused(
    module: str,
) -> None:
    stored = profile_of(GLOBAL)
    stored[module] = profile_of(GLOBAL, GUEST)[module]
    found = plan(stored, {module: _GUEST_ENTRY[module]})
    assert refusals(found.findings) == (_unassigned(module),)
    assert found.rounds == ()
