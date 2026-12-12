from typing import Final, cast

import pytest
from hypothesis import assume, event, given, reject
from pyvelo.engine.diff import Edit, diff_at
from pyvelo.engine.findings import Finding, refusals
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.objects import (
    OBJECT_KINDS,
    ROOT,
    ObjectPlan,
    named_objects,
    plan_objects,
    row_schema,
    stored_objects,
)
from pyvelo.engine.places import field_place, root_place
from pyvelo.engine.records import UNSTATED_WITHOUT_DEFAULT, Context
from pyvelo.engine.schema import check_value
from pyvelo.engine.secrets import unreferenced

from .laws import judged
from .strategies import OBJECT_LAW_KINDS, PROPERTY_SETTINGS, stored_object_rows

CTX: Final = Context()
# TACACS is left out: its required shared secret is never exported.
REBUILT: Final = tuple(k for k in OBJECT_LAW_KINDS if k != "services.tacacs")
_UNTYPED_GROUP: Final = stored_objects(
    {
        "object_groups.address": [
            {
                "id": 1,
                "logicalId": "L1",
                "name": "Servers",
                "type": "address_group",
                "data": [{"ip": "198.51.100.0", "mask": "255.255.255.0"}],
            }
        ]
    }
)


def _row(row_id: int, logical_id: str, name: str, data: Json, **row: Json) -> Json:
    return {"id": row_id, "logicalId": logical_id, "name": name, "data": data, **row}


def _dns(row_id: int, logical_id: str, name: str, **data: Json) -> Json:
    body: Json = {"isPrivate": False, "ipv4Servers": ["10.0.0.1"], **data}
    return _row(row_id, logical_id, name, body, type="dns")


def _plan(rows: dict[str, list[Json]], document: Json) -> ObjectPlan:
    return plan_objects(stored_objects(rows), document, CTX)


def _refusal(plan: ObjectPlan) -> Finding:
    assert not plan.units
    (found,) = plan.findings
    assert found.severity == "refusal"
    return found


def _rows_of(value: Json, kind: str) -> list[dict[str, Json]]:
    held = value
    for step in kind.split("."):
        held = held.get(step) if is_dict(held) else None
    return [row for row in held if is_dict(row)] if is_list(held) else []


def _by_name(rows: list[dict[str, Json]]) -> dict[str, dict[str, Json]]:
    return {cast("str", row["name"]): row for row in rows}


def _data(row: Json) -> Json:
    assert is_dict(row)
    return row["data"]


def _name_of(row: Json) -> Json:
    assert is_dict(row)
    return row["name"]


def _ended(plan: ObjectPlan) -> dict[str, list[dict[str, Json]]]:
    out = {kind: _rows_of(plan.stored, kind) for kind in OBJECT_KINDS}
    for unit in plan.units.values():
        rows = out[unit.kind]
        if is_dict(unit.stored):
            rows.remove(unit.stored)
        if is_dict(unit.end):
            rows.append(unit.end)
    return out


def _case_variants(s: Json, s2: Json, kind: str) -> set[str]:
    names, others = _by_name(_rows_of(s, kind)), _by_name(_rows_of(s2, kind))
    return {a for a in names for b in others if a != b and a.casefold() == b.casefold()}


def _edits(plan: ObjectPlan) -> dict[str, int]:
    return {address: len(unit.edits) for address, unit in plan.units.items()}


def test_an_unknown_data_key_is_refused() -> None:
    plan = _plan(
        {"services.dns": [_dns(1, "L1", "Branch DNS", ipv4Servers=["192.0.2.53"])]},
        {"services": {"dns": {"Branch DNS": {"no_such_key": 1}}}},
    )
    assert _refusal(plan).rule == "unknown_key"


def test_attribute_and_wire_names_read_the_same() -> None:
    rows = {"services.dns": [_dns(1, "L1", "Branch DNS", isPrivate=True)]}
    servers: Json = ["192.0.2.53"]
    by_attr = _plan(
        rows,
        {
            "services": {
                "dns": {"Branch DNS": {"is_private": False, "ipv4_servers": servers}}
            }
        },
    )
    by_wire = _plan(
        rows,
        {
            "services": {
                "dns": {"Branch DNS": {"isPrivate": False, "ipv4Servers": servers}}
            }
        },
    )
    assert not by_attr.findings
    assert not by_wire.findings
    assert _ended(by_attr) == _ended(by_wire)
    (unit,) = by_attr.units.values()
    assert _data(unit.end) == {"isPrivate": False, "ipv4Servers": servers}


def test_named_objects_writes_attribute_names_by_kind_and_name() -> None:
    dns_row = _row(1, "L1", "Branch DNS", {"ipv4Servers": ["192.0.2.53"]}, type="dns")
    tag_row = _row(2, "L2", "Voice", {}, type="prefixTag")
    group_row = _row(
        3,
        "L3",
        "Servers",
        [{"ip": "198.51.100.0", "mask": "255.255.255.0", "rule_type": "netmask"}],
        type="address_group",
    )
    exported = named_objects(
        stored_objects(
            {
                "services.dns": [dns_row],
                "services.prefixTag": [tag_row],
                "object_groups.address": [group_row],
            }
        )
    )
    assert is_dict(exported)
    assert exported["_form"] == "complete"
    services = exported["services"]
    groups = exported["object_groups"]
    assert is_dict(services)
    assert is_dict(groups)
    assert services["dns"] == {"Branch DNS": {"ipv4_servers": ["192.0.2.53"]}}
    assert "prefix_tag" in services
    assert groups["address"] == {
        "Servers": {
            "data": [
                {"ip": "198.51.100.0", "mask": "255.255.255.0", "rule_type": "netmask"}
            ]
        }
    }


def test_a_complete_objects_document_leaves_unnamed_objects_alone() -> None:
    rows = {
        "services.dns": [
            _dns(1, "L1", "A", ipv4Servers=["192.0.2.1"]),
            _dns(2, "L2", "B", ipv4Servers=["192.0.2.2"]),
        ]
    }
    document: Json = {
        "_form": "complete",
        "services": {
            "dns": {"A": {"is_private": False, "ipv4_servers": ["192.0.2.9"]}}
        },
    }
    plan = _plan(rows, document)
    assert not plan.findings
    assert list(plan.units) == ["services.dns[A]"]


def test_a_complete_objects_entry_resets_what_it_leaves_out() -> None:
    rows = {"services.dns": [_dns(1, "L1", "A", isPrivate=True)]}
    document: Json = {
        "_form": "complete",
        "services": {"dns": {"A": {"ipv4_servers": ["10.0.0.1"]}}},
    }
    plan = _plan(rows, document)
    assert not plan.findings
    (unit,) = plan.units.values()
    assert _data(unit.end) == {"ipv4Servers": ["10.0.0.1"]}


def test_a_complete_renamed_entry_resets_what_it_leaves_out() -> None:
    rows = {"services.dns": [_dns(1, "L1", "Old", isPrivate=True)]}
    paired: tuple[dict[str, Json], ...] = ({"_was": ["Old"]}, {"logicalId": "L1"})
    for entry in paired:
        document: Json = {
            "_form": "complete",
            "services": {"dns": {"New": {**entry, "ipv4_servers": ["10.0.0.2"]}}},
        }
        plan = _plan(rows, document)
        assert not plan.findings
        (unit,) = plan.units.values()
        assert _name_of(unit.end) == "New"
        assert _data(unit.end) == {"ipv4Servers": ["10.0.0.2"]}


def test_a_complete_rename_drops_what_the_before_stated() -> None:
    rows = {"services.dns": [_dns(1, "L1", "Old", isPrivate=True)]}
    before: Json = {"services": {"dns": {"Old": {"is_private": True}}}}
    document: Json = {
        "_form": "complete",
        "services": {"dns": {"New": {"_was": ["Old"], "ipv4_servers": ["10.0.0.2"]}}},
    }
    plan = plan_objects(stored_objects(rows), document, CTX, before=before)
    assert not plan.findings
    (unit,) = plan.units.values()
    assert _data(unit.end) == {"ipv4Servers": ["10.0.0.2"]}


def test_a_complete_objects_document_adds_a_new_entry() -> None:
    document: Json = {
        "_form": "complete",
        "services": {"dns": {"New": {"ipv4_servers": ["10.0.0.1"]}}},
    }
    plan = _plan({}, document)
    assert not plan.findings
    (unit,) = plan.units.values()
    assert unit.stored is None
    assert _data(unit.end) == {"ipv4Servers": ["10.0.0.1"]}


def test_an_unknown_form_is_refused() -> None:
    plan = _plan({}, {"_form": "partial"})
    assert _refusal(plan).rule == "form_unknown"


def test_a_complete_before_reads_like_a_complete_document() -> None:
    rows = {"services.dns": [_dns(1, "L1", "A", isPrivate=True)]}
    document: Json = {
        "_form": "complete",
        "services": {"dns": {"A": {"ipv4_servers": ["10.0.0.1"]}}},
    }
    plan = plan_objects(stored_objects(rows), document, CTX, before=document)
    assert not plan.findings
    assert _edits(plan) == {}


@PROPERTY_SETTINGS
@given(stored_object_rows())
def test_c15_the_objects_export_plans_nothing(stored: Json) -> None:
    plan = plan_objects(stored, named_objects(stored), CTX)
    assert refusals(plan.findings) == ()
    assert all(not unit.edits for unit in plan.units.values())
    judged()


def test_an_entry_the_engine_refuses_is_refused_where_it_is_new() -> None:
    plan = plan_objects(stored_objects({}), named_objects(_UNTYPED_GROUP), CTX)
    (found,) = refusals(plan.findings)
    assert found.rule == "unstated_without_default"
    assert found.data == {"field": "rule_type", "why": UNSTATED_WITHOUT_DEFAULT}


def _data_changes(kind: str, after: Json, source: Json) -> tuple[Edit, ...]:
    row = row_schema(kind)
    data = row.by_key("data")
    assert data is not None
    return diff_at(field_place(root_place(row), data), after, source, CTX.scope)


@PROPERTY_SETTINGS
@given(stored_object_rows(REBUILT), stored_object_rows(REBUILT))
def test_c15_the_objects_export_applied_elsewhere_rebuilds_what_it_names(
    s: Json, s2: Json
) -> None:
    assume(not any(_case_variants(s, s2, kind) for kind in REBUILT))
    if check_value(ROOT, unreferenced(s), None):
        event("invalid source")
        reject()
    plan = plan_objects(s2, named_objects(s), CTX)
    assert refusals(plan.findings) == ()
    ended = _ended(plan)
    for kind in OBJECT_KINDS:
        source = _by_name(_rows_of(s, kind))
        before = _by_name(_rows_of(s2, kind))
        after = _by_name(ended[kind])
        for name, row in source.items():
            changes = _data_changes(kind, after[name]["data"], row["data"])
            assert changes == (), (kind, name, changes)
        for name, row in before.items():
            if name not in source:
                assert after[name] == row, (kind, name)
    judged()


def _no_description(empty: Json) -> Json:
    return stored_objects(
        {
            "object_groups.address": [
                _row(
                    1,
                    "L1",
                    "Servers",
                    [
                        {
                            "ip": "198.51.100.0",
                            "mask": "255.255.255.0",
                            "rule_type": "netmask",
                        }
                    ],
                    type="address_group",
                    description=empty,
                )
            ]
        }
    )


@pytest.mark.parametrize("empty", [None, ""])
def test_an_object_without_a_description_is_exported_without_one(empty: Json) -> None:
    exported = named_objects(_no_description(empty))
    assert is_dict(exported)
    groups = exported["object_groups"]
    assert is_dict(groups)
    address = groups["address"]
    assert is_dict(address)
    servers = address["Servers"]
    assert is_dict(servers)
    assert "description" not in servers


@pytest.mark.parametrize("empty", [None, ""])
def test_a_complete_document_leaving_out_an_empty_description_plans_nothing(
    empty: Json,
) -> None:
    document: Json = {
        "_form": "complete",
        "object_groups": {
            "address": {
                "Servers": {
                    "data": [
                        {
                            "ip": "198.51.100.0",
                            "mask": "255.255.255.0",
                            "rule_type": "netmask",
                        }
                    ]
                }
            }
        },
    }
    plan = plan_objects(_no_description(empty), document, CTX)
    assert refusals(plan.findings) == ()
    assert all(not unit.edits for unit in plan.units.values())
