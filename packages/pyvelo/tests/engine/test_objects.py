from dataclasses import replace
from typing import Final

import pytest
from pyvelo.engine.contracts import ObjectStep
from pyvelo.engine.findings import Finding
from pyvelo.engine.json import Json
from pyvelo.engine.objects import (
    OBJECT_KINDS,
    ObjectPlan,
    ObjectUnit,
    object_step,
    plan_objects,
    segment_named,
    stored_objects,
    stored_rows,
)
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.records import Context

CORP: Final = "11111111-1111-4111-8111-111111111111"
BRANCH: Final = "22222222-2222-4222-8222-222222222222"
GUEST: Final = "33333333-3333-4333-8333-333333333333"
FLOWS: Final = "44444444-4444-4444-8444-444444444444"
CTX: Final = Context()


def _row(row_id: int, logical_id: str, name: str, data: Json, **row: Json) -> Json:
    return {
        "id": row_id,
        "logicalId": logical_id,
        "name": name,
        "version": "0",
        "created": "2026-12-01 10:00:00",
        "modified": "2026-12-01 10:00:00",
        "enterpriseId": 7,
        "alertsEnabled": 1,
        "data": data,
        **row,
    }


def _dns(row_id: int, logical_id: str, name: str, **data: Json) -> Json:
    body: Json = {"isPrivate": False, "ipv4Servers": ["10.0.0.1"], **data}
    return _row(row_id, logical_id, name, body, type="dns")


def _plan(rows: dict[str, list[Json]], document: Json) -> ObjectPlan:
    return plan_objects(stored_objects(rows), document, CTX)


def _only(plan: ObjectPlan) -> ObjectUnit:
    assert not plan.findings
    assert len(plan.units) == 1
    return next(iter(plan.units.values()))


def _step(unit: ObjectUnit) -> ObjectStep:
    end = unit.end
    data: Json = end.get("data") if isinstance(end, dict) else None
    return object_step(unit, data)


def _refusal(plan: ObjectPlan) -> Finding:
    assert not plan.units
    (found,) = plan.findings
    assert found.severity == "refusal"
    return found


def test_a_new_dns_service_in_a_document_is_an_insert_of_its_row() -> None:
    document: Json = {
        "services": {
            "dns": {"Corp DNS": {"description": "corp", "ipv4Servers": ["10.1.1.1"]}}
        }
    }
    unit = _only(_plan({}, document))
    assert (unit.kind, unit.address, unit.stored) == (
        "services.dns",
        "services.dns[Corp DNS]",
        None,
    )
    assert _step(unit) == ObjectStep(
        "services.dns",
        "services.dns[Corp DNS]",
        "insert",
        None,
        {
            "name": "Corp DNS",
            "description": "corp",
            "data": {"ipv4Servers": ["10.1.1.1"]},
        },
    )


def test_a_dns_service_changed_is_one_update_with_its_whole_data() -> None:
    stored = _dns(5, CORP, "Corp DNS", ipv6Servers=["fd00::1"])
    document: Json = {"services": {"dns": {"Corp DNS": {"isPrivate": True}}}}
    unit = _only(_plan({"services.dns": [stored]}, document))
    assert unit.stored == stored
    step = _step(unit)
    assert (step.op, step.id, step.unit) == ("update", 5, "services.dns[Corp DNS]")
    assert step.row == {
        "name": "Corp DNS",
        "data": {
            "isPrivate": True,
            "ipv4Servers": ["10.0.0.1"],
            "ipv6Servers": ["fd00::1"],
        },
    }


def test_a_dns_update_of_its_servers_leaves_out_primary_and_secondary() -> None:
    stored = _dns(
        5,
        CORP,
        "Corp DNS",
        ipv4Servers=["10.0.0.1", "10.0.0.2"],
        primary="10.0.0.1",
        secondary="10.0.0.2",
    )
    document: Json = {"services": {"dns": {"Corp DNS": {"ipv4Servers": ["10.0.0.3"]}}}}
    step = _step(_only(_plan({"services.dns": [stored]}, document)))
    assert step.row == {
        "name": "Corp DNS",
        "data": {"isPrivate": False, "ipv4Servers": ["10.0.0.3"]},
    }


def test_a_dns_row_read_with_primary_and_no_server_list_is_sent_as_read() -> None:
    stored = _row(
        5, CORP, "Corp DNS", {"isPrivate": False, "primary": "10.0.0.9"}, type="dns"
    )
    document: Json = {"services": {"dns": {"Corp DNS": {"description": "moved"}}}}
    step = _step(_only(_plan({"services.dns": [stored]}, document)))
    assert step.row == {
        "name": "Corp DNS",
        "description": "moved",
        "data": {"isPrivate": False, "primary": "10.0.0.9"},
    }


@pytest.mark.parametrize(
    "entry",
    [
        pytest.param({"Corp DNS 2": {"_was": ["Corp DNS"]}}, id="former_name"),
        pytest.param({"Corp DNS 2": {"logicalId": CORP}}, id="logical_id"),
    ],
)
def test_a_renamed_service_pairs_by_its_former_name_and_by_a_stated_logical_id(
    entry: Json,
) -> None:
    rows = {"services.dns": [_dns(5, CORP, "Corp DNS"), _dns(6, BRANCH, "Branch")]}
    unit = _only(_plan(rows, {"services": {"dns": entry}}))
    step = _step(unit)
    assert (step.op, step.id, step.unit) == ("update", 5, "services.dns[Corp DNS 2]")
    assert step.row == {
        "name": "Corp DNS 2",
        "data": {"isPrivate": False, "ipv4Servers": ["10.0.0.1"]},
    }


def test_a_delete_directive_is_the_delete_of_that_row() -> None:
    rows = {"services.dns": [_dns(5, CORP, "Corp DNS"), _dns(6, BRANCH, "Branch")]}
    document: Json = {"services": {"dns": {"Branch": {"_op": "delete"}}}}
    unit = _only(_plan(rows, document))
    assert unit.end is None
    assert object_step(unit, None) == ObjectStep(
        "services.dns", "services.dns[Branch]", "delete", 6, None
    )


def test_a_stated_object_id_is_refused_as_a_key() -> None:
    rows = {"services.dns": [_dns(5, CORP, "Corp DNS")]}
    document: Json = {"services": {"dns": {"Corp DNS": {"id": 5, "isPrivate": True}}}}
    found = _refusal(_plan(rows, document))
    where = Path(
        (FieldStep("services"), FieldStep("dns"), ItemStep("Corp DNS"), FieldStep("id"))
    )
    assert (found.rule, found.path) == ("server_owned", where)


def _segment(row_id: int, logical_id: str, name: str, number: int) -> Json:
    data: Json = {
        "segmentId": number,
        "delegateToEnterprise": True,
        "delegateToEnterpriseProxy": True,
    }
    return _row(row_id, logical_id, name, data, type="REGULAR")


def test_a_segment_keeps_its_number_and_a_changed_number_is_refused() -> None:
    rows = {"segments": [_segment(9, GUEST, "Guest", 1)]}
    kept = _plan(rows, {"segments": {"Guest": {"segmentId": 1, "serviceVlan": 5}}})
    step = _step(_only(kept))
    assert step.row == {
        "name": "Guest",
        "type": "REGULAR",
        "data": {
            "segmentId": 1,
            "delegateToEnterprise": True,
            "delegateToEnterpriseProxy": True,
            "serviceVlan": 5,
        },
    }
    changed = _refusal(_plan(rows, {"segments": {"Guest": {"segmentId": 2}}}))
    assert changed.rule == "server_owned"
    assert changed.path.steps[-1] == FieldStep("segmentId")


def test_a_new_segment_is_inserted_without_a_number() -> None:
    document: Json = {"segments": {"Voice": {"type": "REGULAR"}}}
    step = _step(_only(_plan({"segments": [_segment(9, GUEST, "Guest", 1)]}, document)))
    assert (step.op, step.row) == (
        "insert",
        {
            "name": "Voice",
            "type": "REGULAR",
            "data": {"delegateToEnterprise": True, "delegateToEnterpriseProxy": True},
        },
    )


def _ports(entries: list[Json]) -> Json:
    return {"object_groups": {"port": {"Web": {"data": entries}}}}


def test_a_port_group_entry_is_tcp_udp_or_icmp_and_more_than_256_are_refused() -> None:
    tcp: Json = {"proto": 6, "port_low": 80, "port_high": 443}
    icmp: Json = {"proto": 1, "type": 8, "code_low": 0, "code_high": 0}
    step = _step(_only(_plan({}, _ports([tcp, icmp]))))
    assert step.row == {"name": "Web", "data": [tcp, icmp]}
    gre: Json = {"proto": 47, "port_low": 1, "port_high": 1}
    unknown = _refusal(_plan({}, _ports([gre])))
    assert unknown.rule == "invalid"
    many: list[Json] = [
        {"proto": 17, "port_low": n, "port_high": n} for n in range(257)
    ]
    too_many = _refusal(_plan({}, _ports(many)))
    assert (too_many.rule, dict(too_many.data)) == (
        "invalid",
        {"type": "too_long", "max_length": 256},
    )
    assert not _plan({}, _ports(many[:256])).findings


def test_an_unknown_object_kind_is_refused_as_read_only() -> None:
    document: Json = {
        "object_groups": {"idps": {"Strict": {"data": {"idsEnabled": True}}}}
    }
    found = _refusal(_plan({}, document))
    assert (found.rule, dict(found.data)) == (
        "kind_read_only",
        {"kind": "object_groups.idps"},
    )
    secret = _refusal(_plan({}, {"services": {"iaasSubscription": {"Aws": {}}}}))
    assert dict(secret.data) == {"kind": "services.iaasSubscription"}


def _collector(name: str, data_name: str) -> Json:
    data: Json = {"address": "10.2.2.2", "name": data_name, "port": 2055}
    return _row(4, FLOWS, name, data, type="netflowCollector")


def test_netflow_collector_data_name_follows_the_row_on_insert_and_rename() -> None:
    new: Json = {"Flows": {"address": "10.2.2.2", "port": 2055}}
    inserted = _step(_only(_plan({}, {"services": {"netflowCollector": new}})))
    assert inserted.row == {
        "name": "Flows",
        "data": {"address": "10.2.2.2", "port": 2055, "name": "Flows"},
    }
    rows = {"services.netflowCollector": [_collector("Flows", "flows-old")]}
    renamed: Json = {"services": {"netflowCollector": {"Flows 2": {"_was": ["Flows"]}}}}
    step = _step(_only(_plan(rows, renamed)))
    assert step.row == {
        "name": "Flows 2",
        "data": {"address": "10.2.2.2", "name": "Flows 2", "port": 2055},
    }
    kept: Json = {"services": {"netflowCollector": {"Flows": {"port": 9995}}}}
    (as_read_unit,) = _plan(rows, kept).units.values()
    as_read = _step(as_read_unit)
    assert as_read.row == {
        "name": "Flows",
        "data": {"address": "10.2.2.2", "name": "flows-old", "port": 9995},
    }


SECURITY: Final[dict[str, Json]] = {
    "service_group": {"idps": {"id": 5, "logicalId": BRANCH}},
    "idps": {"idsEnabled": True, "ipsEnabled": True, "logEnabled": False},
    "url_category_filtering": {
        "allowAndLogCategories": [3],
        "blockedCategories": [7],
        "unknownCategoryAction": "allow",
    },
    "url_reputation_filtering": {
        "minReputationScore": 40,
        "allowAndLogReputations": [2],
        "unknownReputationAction": "block",
    },
    "malicious_ip_filtering": {"action": "block"},
}
SECURITY_ENTRIES: Final = ("insert", "update", "rename", "delete")


def _security_entry(wire: str, entry: str) -> Json:
    entries: dict[str, Json] = {
        "insert": {"Fresh": SECURITY[wire]},
        "update": {"Strict": {"description": "changed"}},
        "rename": {"Stricter": {"_was": ["Strict"]}},
        "delete": {"Strict": {"_op": "delete"}},
    }
    return entries[entry]


def _security_rows() -> dict[str, list[Json]]:
    kinds = {f"security_objects.{wire}": data for wire, data in SECURITY.items()}
    return {
        kind: [_row(5, CORP, "Strict", data, type=OBJECT_KINDS[kind].type_text)]
        for kind, data in kinds.items()
    }


@pytest.mark.parametrize("entry", SECURITY_ENTRIES)
@pytest.mark.parametrize("wire", sorted(SECURITY))
def test_a_security_object_entry_is_refused_as_read_only(wire: str, entry: str) -> None:
    kind = f"security_objects.{wire}"
    document: Json = {"security_objects": {wire: _security_entry(wire, entry)}}
    found = _refusal(_plan(_security_rows(), document))
    assert (found.rule, dict(found.data)) == ("kind_read_only", {"kind": kind})
    assert found.path == Path((FieldStep("security_objects"), FieldStep(wire)))


def test_restating_stored_security_objects_plans_nothing() -> None:
    rows = _security_rows()
    restated: Json = {
        "security_objects": {
            wire: {"Strict": {"data": data}} for wire, data in SECURITY.items()
        }
    }
    empty: Json = {"security_objects": {wire: {} for wire in SECURITY}}
    unstated: Json = {"services": {}}
    for document in (restated, empty, unstated):
        plan = _plan(rows, document)
        assert (dict(plan.units), plan.findings) == ({}, ())
        held = stored_rows(plan)
        assert held is not None
        assert {kind: held[kind] for kind in rows} == rows


def test_the_writable_kinds_are_the_nine_and_the_security_kinds_are_read_only() -> None:
    assert {
        kind: (held.family, held.usage)
        for kind, held in OBJECT_KINDS.items()
        if not held.writable
    } == {f"security_objects.{wire}": ("object_group", False) for wire in SECURITY}
    assert {kind for kind, held in OBJECT_KINDS.items() if held.writable} == {
        "services.dns",
        "services.prefixTag",
        "services.netflowCollector",
        "services.netflowFilter",
        "services.radius",
        "services.tacacs",
        "object_groups.address",
        "object_groups.port",
        "segments",
    }


def test_a_segment_stated_under_a_new_name_with_its_number_is_a_rename() -> None:
    rows = {"segments": [_segment(9, GUEST, "Guest", 1)]}
    document: Json = {"segments": {"Guest2": {"segmentId": 1}}}
    step = _step(_only(_plan(rows, document)))
    assert (step.op, step.id, step.unit) == ("update", 9, "segments[Guest2]")
    assert step.row == {
        "name": "Guest2",
        "type": "REGULAR",
        "data": {
            "segmentId": 1,
            "delegateToEnterprise": True,
            "delegateToEnterpriseProxy": True,
        },
    }


def test_a_dns_update_stating_other_primary_and_secondary_ignores_them() -> None:
    stored = _dns(5, CORP, "Corp DNS", primary="10.0.0.1", secondary="10.0.0.2")
    document: Json = {
        "services": {
            "dns": {
                "Corp DNS": {
                    "isPrivate": True,
                    "primary": "10.9.9.9",
                    "secondary": "10.9.9.8",
                }
            }
        }
    }
    step = _step(_only(_plan({"services.dns": [stored]}, document)))
    assert step.row == {
        "name": "Corp DNS",
        "data": {
            "isPrivate": True,
            "ipv4Servers": ["10.0.0.1"],
            "primary": "10.0.0.1",
            "secondary": "10.0.0.2",
        },
    }
    only_derived: Json = {"services": {"dns": {"Corp DNS": {"primary": "10.9.9.9"}}}}
    plan = _plan({"services.dns": [stored]}, only_derived)
    assert (plan.units, plan.findings) == ({}, ())


def test_a_new_dns_service_stated_with_primary_only_is_inserted_as_stated() -> None:
    document: Json = {
        "services": {"dns": {"Corp DNS": {"isPrivate": False, "primary": "10.1.1.1"}}}
    }
    step = _step(_only(_plan({}, document)))
    assert (step.op, step.row) == (
        "insert",
        {"name": "Corp DNS", "data": {"isPrivate": False, "primary": "10.1.1.1"}},
    )


def test_a_stored_port_group_entry_without_a_protocol_reads_as_before() -> None:
    entries: list[Json] = [
        {"port_low": 80, "port_high": 443},
        {"type": 8, "code_low": 0, "code_high": 0},
    ]
    stored = _row(3, GUEST, "Web", entries, type="port_group")
    document: Json = {"object_groups": {"port": {"Web": {"description": "web"}}}}
    step = _step(_only(_plan({"object_groups.port": [stored]}, document)))
    assert step.row == {"name": "Web", "description": "web", "data": entries}


def test_a_netflow_row_whose_data_name_differs_is_planned_with_a_warning() -> None:
    rows = {"services.netflowCollector": [_collector("Flows", "flows-old")]}
    plan = _plan(rows, {"services": {"netflowCollector": {"Flows": {"port": 9995}}}})
    assert len(plan.units) == 1
    (found,) = plan.findings
    where = Path(
        (
            FieldStep("services"),
            FieldStep("netflowCollector"),
            ItemStep("Flows"),
            FieldStep("data"),
            FieldStep("name"),
        )
    )
    assert (found.rule, found.severity, found.path, dict(found.data)) == (
        "data_name_differs",
        "warning",
        where,
        {"stored": "flows-old", "name": "Flows"},
    )


def test_a_cleared_description_is_sent_as_null() -> None:
    data: Json = {"isPrivate": False}
    stored = _row(5, CORP, "Corp DNS", data, type="dns", description="old")
    document: Json = {"services": {"dns": {"Corp DNS": {"description": None}}}}
    step = _step(_only(_plan({"services.dns": [stored]}, document)))
    assert (step.op, step.row) == (
        "update",
        {
            "name": "Corp DNS",
            "description": None,
            "data": {"isPrivate": False},
        },
    )


def test_a_segment_object_with_a_text_id_matches_its_entry() -> None:
    text = _row(9, GUEST, "Guest", {"segmentId": "1"}, type="REGULAR")
    document: Json = {"segments": {"Guest2": {"segmentId": 1}}}
    plan = _plan({"segments": [text]}, document)
    restated = Path(
        (
            FieldStep("segments"),
            ItemStep("Guest"),
            FieldStep("data"),
            FieldStep("segmentId"),
        )
    )
    assert {(f.rule, f.path) for f in plan.findings} == {("server_owned", restated)}
    unit = _only(_plan({"segments": [_segment(9, GUEST, "Guest", 1)]}, document))
    texted = replace(unit, stored=text)
    assert segment_named(texted) == segment_named(unit) != ()
