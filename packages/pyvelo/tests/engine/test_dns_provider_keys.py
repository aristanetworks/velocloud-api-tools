from typing import Any, Final, cast

import pytest
from pyvelo.engine.contracts import RowIds, RowPlan, plan_row
from pyvelo.engine.derive import RowKey
from pyvelo.engine.diff import Move
from pyvelo.engine.facts import Facts, SegmentFact, ServiceFact
from pyvelo.engine.json import Json
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import Context, DocumentError

FIRST: Final = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
SECOND: Final = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
SEGMENT: Final = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
PRIVATE: Final = "deviceSettings:dns:privateProviders"
BACKUP: Final = "deviceSettings:dns:backupProvider"
IDS: Final = RowIds(10, 20)
FACTS: Final = Facts(
    segments={0: SegmentFact(30, "Global", SEGMENT)},
    services={FIRST: ServiceFact(41, "dns"), SECOND: ServiceFact(42, "dns")},
)


def _row(ref: str, logical_id: str, object_id: int, name: str) -> dict[str, Json]:
    return {
        "ref": ref,
        "name": name,
        "logicalId": logical_id,
        "enterpriseObjectId": object_id,
        "segmentObjectId": 30,
    }


def _plan(
    arm: str,
    stored: Json,
    document: Json,
    rows: list[Json],
    *,
    source_interface: str = "",
) -> RowPlan:
    patch: dict[str, Json] = {} if document is None else {arm: document}
    if source_interface:
        patch["sourceInterface"] = source_interface
    doc: Json = {"segments": {"Global": {"dns": patch}}}
    return plan_row(
        "deviceSettings",
        {
            "segments": [
                {
                    "segment": {
                        "segmentId": 0,
                        "name": "Global",
                        "segmentLogicalId": SEGMENT,
                    },
                    "dns": {
                        "primaryProvider": {},
                        "backupProvider": {},
                        "privateProviders": {},
                        "override": True,
                        arm: stored,
                    },
                }
            ]
        },
        doc,
        Context(scope=Scope("edge", "deviceSettings")),
        refs={f"deviceSettings:dns:{arm}": rows},
        facts=FACTS,
        send_refs=True,
        ids=IDS,
    )


def _arm(plan: RowPlan, arm: str) -> Json:
    return cast("dict[str, Any]", plan.payload)["segments"][0]["dns"][arm]


def test_private_providers_with_one_ref_pair_by_service_when_reordered() -> None:
    first: Json = {"ref": PRIVATE, "name": "First"}
    second: Json = {"ref": PRIVATE, "name": "Second"}
    rows: list[Json] = [
        _row(PRIVATE, SECOND, 42, "Second"),
        _row(PRIVATE, FIRST, 41, "First"),
    ]
    found = _plan(
        "privateProviders", [first, second], {"Second": {"_position": "first"}}, rows
    )
    assert found.rows.added == found.rows.removed == frozenset()
    assert found.findings == ()
    assert _arm(found, "privateProviders") == [second, first]
    assert found.refs == {PRIVATE: rows}
    (move,) = found.edits
    assert isinstance(move, Move)
    assert move.path == Path(
        (
            FieldStep("segments"),
            ItemStep("Global"),
            FieldStep("dns"),
            FieldStep("privateProviders"),
            ItemStep(SECOND),
        )
    )


@pytest.mark.parametrize(
    "arm", ["primaryProvider", "backupProvider", "privateProviders"]
)
def test_deleting_a_list_provider_preserves_its_sibling_and_taken_row(arm: str) -> None:
    ref = f"deviceSettings:dns:{arm}"
    first: Json = {"ref": ref, "logicalId": FIRST}
    second: Json = {"ref": ref, "logicalId": SECOND}
    legacy: Json = {"ref": ref}
    keep = _row(ref, SECOND, 42, "Second")
    drop = _row(ref, FIRST, 41, "First")
    found = _plan(
        arm, [first, second, legacy], {FIRST: {"_op": "delete"}}, [keep, drop]
    )
    assert found.findings == ()
    assert found.rows.removed == {RowKey(ref, FIRST, 0)}
    assert _arm(found, arm) == [second, legacy]
    assert found.refs == {ref: [keep]}
    assert found.dropped == ((RowKey(ref, FIRST, 0), drop),)
    read_back = _plan(arm, [second, legacy], None, [keep])
    assert not read_back.changed
    assert read_back.findings == ()


def test_ambiguous_names_in_provider_list_do_not_bind_by_row_order() -> None:
    old: Json = [{"ref": PRIVATE, "name": "Same"}, {"ref": PRIVATE}]
    rows: list[Json] = [
        _row(PRIVATE, SECOND, 42, "Same"),
        _row(PRIVATE, FIRST, 41, "Same"),
    ]
    found = _plan("privateProviders", old, None, rows)
    assert not found.changed
    assert found.findings == ()
    assert _arm(found, "privateProviders") == old
    assert found.filled == found.payload


def test_legacy_private_stub_preserves_multiple_rows() -> None:
    stored: Json = {"ref": PRIVATE}
    rows: list[Json] = [
        _row(PRIVATE, SECOND, 42, "Second"),
        _row(PRIVATE, FIRST, 41, "First"),
    ]
    found = _plan("privateProviders", stored, None, rows, source_interface="GE1")
    assert found.changed
    assert found.findings == ()
    assert _arm(found, "privateProviders") == stored
    assert found.refs == {PRIVATE: rows}


def test_legacy_backup_object_updates_the_association_only() -> None:
    stored: Json = {"ref": BACKUP}
    backup = _row(BACKUP, FIRST, 41, "First")
    found = _plan("backupProvider", stored, {"service": SECOND}, [backup])
    assert found.findings == ()
    assert _arm(found, "backupProvider") == stored
    assert found.dropped == ((RowKey(BACKUP, FIRST, 0), backup),)
    assert found.refs == {
        BACKUP: [
            {
                "configurationId": 10,
                "moduleId": 20,
                "enterpriseObjectId": 42,
                "ref": BACKUP,
                "segmentObjectId": 30,
            }
        ]
    }


def test_adding_a_list_provider_writes_a_selector_and_an_association() -> None:
    found = _plan("privateProviders", [], {FIRST: {"_op": "add"}}, [])
    assert found.findings == ()
    assert found.rows.added == {RowKey(PRIVATE, FIRST, 0)}
    assert _arm(found, "privateProviders") == [{"ref": PRIVATE, "logicalId": FIRST}]
    assert found.refs == {
        PRIVATE: [
            {
                "configurationId": 10,
                "moduleId": 20,
                "enterpriseObjectId": 41,
                "ref": PRIVATE,
                "segmentObjectId": 30,
            }
        ]
    }


def test_list_provider_requires_deleting_the_item_instead_of_clearing_its_service() -> (
    None
):
    stored: Json = [{"ref": PRIVATE, "logical_id": FIRST}]
    rows: list[Json] = [_row(PRIVATE, FIRST, 41, "First")]
    with pytest.raises(DocumentError) as raised:
        _ = _plan("privateProviders", stored, {FIRST: {"service": None}}, rows)
    assert raised.value.rule == "record"
    assert raised.value.path.steps[-1] == ItemStep(FIRST)


def test_replacing_values_in_a_legacy_list_preserves_unstated_payload_fields() -> None:
    stored: Json = [{"ref": BACKUP, "name": "Before", "ipv4Servers": ["192.0.2.3"]}]
    found = _plan("backupProvider", stored, [{"name": "After"}], [])
    assert found.findings == ()
    assert _arm(found, "backupProvider") == [
        {"ref": BACKUP, "name": "After", "ipv4Servers": ["192.0.2.3"]}
    ]
