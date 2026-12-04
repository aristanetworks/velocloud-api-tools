from typing import Any, Final

import pytest
from pyvelo.engine.check import check
from pyvelo.engine.configuration import Unit
from pyvelo.engine.contracts import ModuleStep, ObjectStep
from pyvelo.engine.emit import SaveStep
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import Finding, refusals
from pyvelo.engine.json import Json, is_dict
from pyvelo.engine.objects import (
    ROOT,
    ObjectPlan,
    ObjectUnit,
    break_name_cycles,
    plan_objects,
    stored_objects,
    temporary_name,
)
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import Context
from pyvelo.engine.save import ConfigurationPart, plan_save
from pyvelo.engine.schedule import Plan
from segment_helpers import GLOBAL, ds_entry

from .test_minted import CTX as NAMED_CTX
from .test_minted import FACTS as NAMED_FACTS
from .test_minted import PRIMARY, ROWS, P

CORP: Final = "11111111-1111-4111-8111-111111111111"
BRANCH: Final = "22222222-2222-4222-8222-222222222222"
GUEST: Final = "33333333-3333-4333-8333-333333333333"
IDS: Final = {CORP: 5, BRANCH: 6, GUEST: 7}
CTX: Final = Context()
DNS: Final = Path((FieldStep("services"), FieldStep("dns")))
DATA: Final[Json] = {"isPrivate": False, "ipv4Servers": ["10.0.0.1"]}


def _dns(logical_id: str, name: str) -> Json:
    return {
        "id": IDS[logical_id],
        "logicalId": logical_id,
        "name": name,
        "enterpriseId": 7,
        "type": "dns",
        "data": DATA,
    }


def _objects(stored: dict[str, str], document: Json) -> ObjectPlan:
    rows = [_dns(logical_id, name) for name, logical_id in stored.items()]
    return plan_objects(stored_objects({"services.dns": rows}), document, CTX)


def _named(**names: str) -> Json:
    return {
        "services": {"dns": {new: {"logicalId": was} for new, was in names.items()}}
    }


def _save(stored: dict[str, str], document: Json) -> Plan[SaveStep]:
    return plan_save([], _objects(stored, document), Facts(), CTX)


def _writes(found: Plan[SaveStep]) -> list[list[tuple[Json, Json]]]:
    assert refusals(found.findings) == ()
    out: list[list[tuple[Json, Json]]] = []
    for each in found.rounds:
        steps = [s for s in each if isinstance(s, ObjectStep)]
        assert len(steps) == len(each)
        assert all(s.op == "update" for s in steps)
        out.append(
            [(s.id, s.row["name"] if isinstance(s.row, dict) else None) for s in steps]
        )
    return out


def test_the_temporary_name_is_the_old_name_and_the_head_of_the_logical_id() -> None:
    assert temporary_name("A", CORP) == "A ~11111111"


def test_two_dns_services_that_swap_names_save_in_three_writes() -> None:
    found = _save({"A": CORP, "B": BRANCH}, _named(A=BRANCH, B=CORP))
    assert _writes(found) == [[(5, "A ~11111111")], [(6, "A")], [(5, "B")]]
    first, second, third = (each[0] for each in found.rounds)
    assert first == ObjectStep(
        "services.dns",
        "services.dns[A ~11111111]",
        "update",
        5,
        {"name": "A ~11111111", "data": DATA},
    )
    assert second == ObjectStep(
        "services.dns", "services.dns[A]", "update", 6, {"name": "A", "data": DATA}
    )
    assert third == ObjectStep(
        "services.dns", "services.dns[B]", "update", 5, {"name": "B", "data": DATA}
    )


def test_a_swap_with_a_data_change_sends_the_change_with_the_final_name() -> None:
    document: Json = {
        "services": {
            "dns": {
                "A": {"logicalId": BRANCH},
                "B": {"logicalId": CORP, "isPrivate": True},
            }
        }
    }
    found = _save({"A": CORP, "B": BRANCH}, document)
    first, _, third = (each[0] for each in found.rounds)
    assert isinstance(first, ObjectStep)
    assert isinstance(third, ObjectStep)
    assert first.row == {"name": "A ~11111111", "data": DATA}
    assert third.row == {"name": "B", "data": {**DATA, "isPrivate": True}}


def test_a_ring_of_three_renames_takes_one_temporary_name() -> None:
    found = _save(
        {"A": CORP, "B": BRANCH, "C": GUEST}, _named(B=CORP, C=BRANCH, A=GUEST)
    )
    assert _writes(found) == [
        [(5, "A ~11111111")],
        [(7, "A")],
        [(6, "C")],
        [(5, "B")],
    ]


def test_a_chain_of_renames_is_ordered_without_a_temporary_name() -> None:
    objects = _objects({"A": CORP, "B": BRANCH}, _named(B=CORP, C=BRANCH))
    assert break_name_cycles(objects) == objects
    found = plan_save([], objects, Facts(), CTX)
    assert _writes(found) == [[(6, "C")], [(5, "B")]]


@pytest.mark.parametrize(
    ("stored", "writes"),
    [
        pytest.param(
            {"A ~11111111": CORP, "B": BRANCH},
            [[(6, "A")], [(5, "B")]],
            id="after_the_first",
        ),
        pytest.param(
            {"A ~11111111": CORP, "A": BRANCH}, [[(5, "B")]], id="after_the_second"
        ),
        pytest.param({"B": CORP, "A": BRANCH}, [], id="done"),
    ],
)
def test_a_swap_stopped_after_its_first_write_finishes_when_the_document_states_the_ids(
    stored: dict[str, str], writes: list[list[tuple[Json, Json]]]
) -> None:
    assert _writes(_save(stored, _named(A=BRANCH, B=CORP))) == writes


def _temporary_row() -> Finding:
    held = DNS.child(ItemStep("A ~11111111"))
    data: dict[str, Json] = {"name": "A ~11111111", "logicalId": CORP}
    return Finding(Path(()), held, "temporary_name", "refusal", data)


def test_a_swap_stopped_after_its_first_write_without_ids_is_refused_naming_the_temporary_row() -> (  # noqa: E501 (a test's name)
    None
):
    stopped = {"A ~11111111": CORP, "B": BRANCH}
    by_former: Json = {
        "services": {"dns": {"A": {"_was": ["B"]}, "B": {"_was": ["A"]}}}
    }
    objects = _objects(stopped, by_former)
    claimed = Finding(
        Path(()),
        DNS.child(ItemStep("B")),
        "duplicate",
        "refusal",
        {"names": ["A", "B"]},
    )
    assert objects.findings == (claimed, _temporary_row())
    assert plan_save([], objects, Facts(), CTX).rounds == ()


def test_a_stopped_swap_stated_without_renames_is_refused_naming_the_temporary_row() -> (  # noqa: E501 (a test's name)
    None
):
    stopped = {"A ~11111111": CORP, "B": BRANCH}
    plain: Json = {"services": {"dns": {"A": {"isPrivate": False}, "B": {}}}}
    objects = _objects(stopped, plain)
    assert objects.findings == (_temporary_row(),)
    assert plan_save([], objects, Facts(), CTX).rounds == ()


def test_a_rename_into_a_name_another_row_keeps_is_refused() -> None:
    objects = _objects({"A": CORP, "B": BRANCH}, _named(B=CORP))
    refused = Finding(Path(()), DNS.child(ItemStep("A")), "exists", "refusal")
    assert objects.findings == (refused,)


def test_a_rename_into_a_name_another_row_keeps_in_other_case_is_refused() -> None:
    objects = _objects({"A": CORP, "B": BRANCH}, _named(b=CORP))
    (found,) = refusals(objects.findings)
    assert (found.rule, found.data) == (
        "names_differ_only_in_case",
        {"names": ["B", "b"]},
    )


def test_a_chain_of_renames_differing_in_case_is_ordered() -> None:
    found = _save({"A": CORP, "B": BRANCH}, _named(b=CORP, C=BRANCH))
    assert _writes(found) == [[(6, "C")], [(5, "b")]]


def test_a_swap_of_names_differing_in_case_takes_a_temporary_name() -> None:
    found = _save({"A": CORP, "B": BRANCH}, _named(b=CORP, a=BRANCH))
    assert _writes(found) == [[(5, "A ~11111111")], [(6, "a")], [(5, "b")]]


def test_a_rename_in_case_only_is_one_write() -> None:
    found = _save({"Corp": CORP}, _named(CORP=CORP))
    assert _writes(found) == [[(5, "CORP")]]


@pytest.mark.parametrize(
    ("names", "stated", "rule"),
    [
        (("Lab", "lab"), "Lab", "names_differ_only_in_case"),
        (("Lab", "lab"), "lab", "names_differ_only_in_case"),
        (("Lab", "lab"), "LAB", "names_differ_only_in_case"),
        (("Lab", "Lab"), "Lab", "several_items"),
        (("Lab", "Lab"), "lab", "names_differ_only_in_case"),
    ],
)
def test_a_name_two_stored_rows_share_without_regard_to_case_is_refused(
    names: tuple[str, str], stated: str, rule: str
) -> None:
    rows = [_dns(CORP, names[0]), _dns(BRANCH, names[1])]
    document: Json = {"services": {"dns": {stated: {"isPrivate": True}}}}
    objects = plan_objects(stored_objects({"services.dns": rows}), document, CTX)
    assert [f.rule for f in refusals(objects.findings)] == [rule]


def test_a_stored_pair_sharing_a_name_without_regard_to_case_is_left_alone() -> None:
    rows = [_dns(CORP, "Lab"), _dns(BRANCH, "lab"), _dns(GUEST, "Other")]
    document: Json = {"services": {"dns": {"Other": {"isPrivate": True}}}}
    objects = plan_objects(stored_objects({"services.dns": rows}), document, CTX)
    assert refusals(objects.findings) == ()
    assert list(objects.units) == ["services.dns[Other]"]


def test_a_new_name_differing_only_in_case_from_a_stored_one_is_refused() -> None:
    document: Json = {"services": {"dns": {"CORP": dict(DATA)}}}
    objects = _objects({"Corp": CORP}, document)
    (found,) = refusals(objects.findings)
    assert (found.rule, found.data) == (
        "names_differ_only_in_case",
        {"names": ["CORP", "Corp"]},
    )


def test_a_new_name_freed_in_other_case_by_a_rename_waits_for_it() -> None:
    document: Json = {
        "services": {"dns": {"Other": {"logicalId": CORP}, "corp": dict(DATA)}}
    }
    found = _save({"Corp": CORP}, document)
    assert refusals(found.findings) == ()
    rounds = [
        [
            (s.op, s.row.get("name"))
            for s in each
            if isinstance(s, ObjectStep) and is_dict(s.row)
        ]
        for each in found.rounds
    ]
    assert rounds == [[("update", "Other")], [("insert", "corp")]]


def _provider(name: str) -> dict[str, Json]:
    provider: Json = {"dns": {"primary_provider": {"service": name}}}
    return {"deviceSettings": {"segments": {GLOBAL[1]: provider}}}


def _profile_units() -> dict[str, Unit]:
    entry = ds_entry(GLOBAL)
    entry["dns"] = {"primaryProvider": {"ref": PRIMARY}}
    return {"deviceSettings": Unit("deviceSettings", 110, 5, {"segments": [entry]}, {})}


def _provider_row(found: Plan[SaveStep]) -> Any:
    (write,) = [s for s in found.rounds[0] if isinstance(s, ModuleStep)]
    refs: Any = write.refs
    (row,) = refs[PRIMARY]
    return row


def _renamed_and_named(name: str) -> Plan[SaveStep]:
    renamed: Json = {"services": {"dns": {"Edge DNS 2": {"_was": ["Edge DNS"]}}}}
    objects = plan_objects(stored_objects(ROWS), renamed, NAMED_CTX)
    assert objects.findings == ()
    part = ConfigurationPart("profile", P, _profile_units(), _provider(name))
    return plan_save([part], objects, NAMED_FACTS, NAMED_CTX)


def test_a_stored_object_renamed_in_the_save_is_named_by_its_new_name_only() -> None:
    found = _renamed_and_named("Edge DNS 2")
    assert refusals(found.findings) == ()
    assert _provider_row(found)["enterpriseObjectId"] == 42
    (refused,) = refusals(_renamed_and_named("Edge DNS").findings)
    provider = (FieldStep("dns"), FieldStep("primaryProvider"), FieldStep("service"))
    assert refused.path.steps[-3:] == provider
    assert (refused.rule, refused.data) == (
        "names",
        {"identity": "NetworkServiceIdentity", "text": "Edge DNS"},
    )


def _collector(logical_id: str, name: str) -> Json:
    return {
        "id": IDS[logical_id],
        "logicalId": logical_id,
        "name": name,
        "enterpriseId": 7,
        "type": "netflowCollector",
        "data": {"address": "10.2.2.2", "name": name, "port": 2055},
    }


def test_a_netflow_collector_swap_moves_its_data_name_through_the_temporary_name() -> (
    None
):
    rows = [_collector(CORP, "A"), _collector(BRANCH, "B")]
    stored = stored_objects({"services.netflowCollector": rows})
    document: Json = {
        "services": {
            "netflowCollector": {"A": {"logicalId": BRANCH}, "B": {"logicalId": CORP}}
        }
    }
    found = plan_save([], plan_objects(stored, document, CTX), Facts(), CTX)
    assert refusals(found.findings) == ()
    steps = [each[0] for each in found.rounds]
    assert all(isinstance(s, ObjectStep) for s in steps)
    seen = [
        (s.id, s.row["name"], s.row["data"]["name"])
        for s in steps
        if isinstance(s, ObjectStep) and isinstance(s.row, dict)
        if isinstance(s.row["data"], dict)
    ]
    assert seen == [
        (5, "A ~11111111", "A ~11111111"),
        (6, "A", "A"),
        (5, "B", "B"),
    ]


def _nothing_lost(units: list[ObjectUnit], first: list[Json]) -> None:
    rows = [r for r in first if is_dict(r)]
    for unit in units:
        end, held = unit.end, unit.stored
        assert is_dict(end)
        assert is_dict(held)
        row = {"name": end["name"], "data": end["data"]}
        rows = [{**r, **row} if r["id"] == held["id"] else r for r in rows]
        after = stored_objects({"services.netflowCollector": rows})
        found = check(ROOT, unit.edits, after, after, Scope())
        assert found.lost == ()
        assert len(found.held) == len(unit.edits)


def test_a_netflow_collector_rename_is_checked_as_stored() -> None:
    rows = [_collector(CORP, "A")]
    stored = stored_objects({"services.netflowCollector": rows})
    document: Json = {"services": {"netflowCollector": {"Z": {"_was": ["A"]}}}}
    (unit,) = plan_objects(stored, document, CTX).units.values()
    _nothing_lost([unit], rows)


def test_each_write_of_a_netflow_collector_swap_is_checked_as_stored() -> None:
    rows = [_collector(CORP, "A"), _collector(BRANCH, "B")]
    stored = stored_objects({"services.netflowCollector": rows})
    document: Json = {
        "services": {
            "netflowCollector": {"A": {"logicalId": BRANCH}, "B": {"logicalId": CORP}}
        }
    }
    objects = plan_objects(stored, document, CTX)
    planned = break_name_cycles(objects)
    found = plan_save([], objects, Facts(), CTX)
    ordered = [
        planned.units[step.unit]
        for each in found.rounds
        for step in each
        if isinstance(step, ObjectStep)
    ]
    assert len(ordered) == 3
    _nothing_lost(ordered, rows)
