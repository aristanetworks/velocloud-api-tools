import uuid
from typing import Any, Final, cast

import pytest
import ui_bases
from pyvelo.core.identity import NetworkServiceIdentity, SegmentIdentity
from pyvelo.engine.contracts import RowIds, RowPlan, plan_row
from pyvelo.engine.derive import RowKey
from pyvelo.engine.diff import Move, diff
from pyvelo.engine.document import document, plan_edits, read_document
from pyvelo.engine.export import named
from pyvelo.engine.facts import Facts, SegmentFact, ServiceFact
from pyvelo.engine.json import Json, copy_json
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.records import Context, DocumentError
from pyvelo.engine.schema import MODULE_ROOTS, schema_of

from .document_support import profile_for
from .test_names import StubLookup, StubTable

FIRST: Final = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
SECOND: Final = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
SEGMENT: Final = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
PRIVATE: Final = "deviceSettings:dns:privateProviders"
BACKUP: Final = "deviceSettings:dns:backupProvider"
IDS: Final = RowIds(10, 20)
SCOPE: Final = Scope("edge", "deviceSettings")
CTX: Final = Context(
    scope=SCOPE,
    names=StubLookup(
        NetworkServiceIdentity("First", uuid.UUID(FIRST), 41, "dns"),
        tables={NetworkServiceIdentity: StubTable(), SegmentIdentity: StubTable()},
    ),
)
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


def _stored(arm: str, providers: Json) -> Json:
    entry = ui_bases.ui_segment_entry(
        "deviceSettings",
        {"segmentId": 0, "name": "Global", "segmentLogicalId": SEGMENT},
    )
    entry["dns"] = {**entry["dns"], "override": True, arm: providers}
    return ui_bases.ui_module("deviceSettings", [entry])


def _plan_document(
    arm: str,
    raw: Json,
    doc: Json,
    rows: list[Json],
    *,
    before: Json = None,
) -> RowPlan:
    return plan_row(
        "deviceSettings",
        raw,
        doc,
        CTX,
        refs={f"deviceSettings:dns:{arm}": rows},
        facts=FACTS,
        send_refs=True,
        ids=IDS,
        before=before,
    )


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
    return _plan_document(arm, _stored(arm, stored), doc, rows)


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


@pytest.mark.parametrize("layer", ["edge", "profile"])
@pytest.mark.parametrize(
    "arm", ["primaryProvider", "backupProvider", "privateProviders"]
)
def test_written_empty_provider_object_drops_only_its_service(
    arm: str, layer: Layer
) -> None:
    sibling = "backupProvider" if arm == "privateProviders" else "privateProviders"
    ref, other = f"deviceSettings:dns:{arm}", f"deviceSettings:dns:{sibling}"
    stored = cast("dict[str, Any]", _stored(arm, [{"ref": ref, "logicalId": FIRST}]))
    stored["segments"][0]["dns"][sibling] = [
        {"ref": other, "logicalId": SECOND, "ipv4Servers": ["192.0.2.2"]}
    ]
    expected = copy_json(stored)
    expected["segments"][0]["dns"][arm] = {}
    dropped, kept = _row(ref, FIRST, 41, "First"), _row(other, SECOND, 42, "Second")
    remaining: dict[str, Json] = {other: [kept]}
    if layer == "profile":
        segment_ref = "deviceSettings:segment"
        remaining[segment_ref] = [
            {"ref": segment_ref, "enterpriseObjectId": 30, "data": {"segmentId": 0}}
        ]
    scope = Scope(layer, "deviceSettings")
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    ctx = Context(scope, names=CTX.names)

    def replay(statement: Json, before: Json = None) -> RowPlan:
        return plan_row(
            "deviceSettings",
            stored,
            statement,
            ctx,
            refs={ref: [dropped], **remaining},
            facts=FACTS,
            send_refs=True,
            ids=IDS,
            before=before,
        )

    blank = replay({"segments": {"Global": {"dns": {arm: {}}}}})
    assert blank.payload == stored
    assert not blank.changed
    assert not blank.rows.removed

    written = document(root, diff(root, stored, expected, scope), stored, scope)
    for before in [None, {}]:
        planned = replay(written, before)
        assert planned.payload == expected
        assert planned.findings == ()
        assert planned.rows.removed == {RowKey(ref, FIRST, 0)}
        assert planned.dropped == ((RowKey(ref, FIRST, 0), dropped),)
        assert planned.refs == remaining


def test_ambiguous_names_in_provider_list_do_not_bind_by_row_order() -> None:
    old: Json = [{"ref": PRIVATE, "name": "Same"}, {"ref": PRIVATE}]
    rows: list[Json] = [
        _row(PRIVATE, SECOND, 42, "Same"),
        _row(PRIVATE, FIRST, 41, "Same"),
    ]
    raw = _stored("privateProviders", old)
    doc = named(
        schema_of(MODULE_ROOTS["deviceSettings"]),
        raw,
        SCOPE,
        profile=profile_for(SCOPE),
    )
    found = _plan_document("privateProviders", raw, doc, rows)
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


@pytest.mark.parametrize("identity_field", ["logicalId", "name"])
def test_exported_provider_list_replays_without_dropping_associations(
    identity_field: str,
) -> None:
    providers: list[Json] = [
        {
            "ref": PRIVATE,
            identity_field: logical_id if identity_field == "logicalId" else name,
        }
        for logical_id, name in [(FIRST, "First"), (SECOND, "Second")]
    ]
    raw = _stored("privateProviders", providers)
    doc = named(
        schema_of(MODULE_ROOTS["deviceSettings"]),
        raw,
        SCOPE,
        profile=profile_for(SCOPE),
    )
    rows: list[Json] = [
        _row(PRIVATE, SECOND, 42, "Second"),
        _row(PRIVATE, FIRST, 41, "First"),
    ]
    replay = _plan_document("privateProviders", raw, doc, rows)
    assert replay.rows.removed == frozenset()
    assert replay.edits == ()
    assert replay.payload == raw


def test_a_complete_provider_list_naming_a_provider_keeps_its_stored_service() -> None:
    stored = _stored(
        "privateProviders", [{"ref": PRIVATE, "name": "First", "service": FIRST}]
    )
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    doc = cast("dict[str, Any]", named(root, stored, SCOPE, profile=profile_for(SCOPE)))
    assert doc["_form"] == "complete"
    (segment,) = doc["segments"]
    segment["dns"]["private_providers"] = [{"ref": PRIVATE, "name": "First"}]
    reading = read_document(root, doc, stored, ctx=CTX)
    assert plan_edits(root, stored, reading, SCOPE) == ()


def test_editing_a_provider_label_keeps_both_associations_readable() -> None:
    first: Json = {"ref": PRIVATE, "name": "First"}
    second: Json = {"ref": PRIVATE, "name": "Second"}
    rows: list[Json] = [
        _row(PRIVATE, FIRST, 41, "First"),
        _row(PRIVATE, SECOND, 42, "Second"),
    ]
    planned = _plan(
        "privateProviders", [first, second], {SECOND: {"name": "First"}}, rows
    )
    assert planned.refs == {PRIVATE: rows}
    sent = _arm(planned, "privateProviders")
    replay = _plan("privateProviders", sent, {FIRST: {"_op": "delete"}}, rows)
    assert replay.rows.removed == {RowKey(PRIVATE, FIRST, 0)}
    assert replay.refs == {PRIVATE: [rows[1]]}


@pytest.mark.parametrize(
    "arm", ["primaryProvider", "backupProvider", "privateProviders"]
)
@pytest.mark.parametrize("after_provider", [None, {}], ids=["omitted", "empty"])
@pytest.mark.parametrize(
    "provider_statement",
    [[{"service": FIRST}], {FIRST: {}}, {"First": {}}],
    ids=["list", "logical-id-selector", "name-selector"],
)
def test_omitting_dns_removes_a_stated_list_provider_and_its_association(
    arm: str, provider_statement: Json, after_provider: Json
) -> None:
    ref = f"deviceSettings:dns:{arm}"
    stored = _stored(
        arm,
        [
            {"ref": ref, "name": "First", "logicalId": FIRST},
            {"ref": ref, "name": "Second", "logicalId": SECOND},
        ],
    )
    before: Json = {"segments": {"Global": {"dns": {arm: provider_statement}}}}
    rows: list[Json] = [_row(ref, FIRST, 41, "First"), _row(ref, SECOND, 42, "Second")]
    after: Json = (
        {}
        if after_provider is None
        else {"segments": {"Global": {"dns": {arm: after_provider}}}}
    )
    result = _plan_document(arm, stored, after, rows, before=before)
    assert result.rows.removed == {RowKey(ref, FIRST, 0)}
    assert result.refs == {ref: [rows[1]]}
    assert result.payload == _stored(
        arm, [{"ref": ref, "name": "Second", "logicalId": SECOND}]
    )


def test_an_explicit_legacy_provider_object_replaces_a_stored_list() -> None:
    rows: list[Json] = [
        _row(BACKUP, FIRST, 41, "First"),
        _row(BACKUP, SECOND, 42, "Second"),
    ]
    stored: Json = [
        {"ref": BACKUP, "logicalId": FIRST},
        {"ref": BACKUP, "logicalId": SECOND},
    ]
    result = _plan("backupProvider", stored, {"service": FIRST}, rows)
    assert result.rows.removed == {RowKey(BACKUP, SECOND, 0)}
    assert result.refs == {BACKUP: [rows[0]]}
    assert _arm(result, "backupProvider") == {"ref": BACKUP}


@pytest.mark.parametrize(
    "arm", ["primaryProvider", "backupProvider", "privateProviders"]
)
@pytest.mark.parametrize("label", [{}, {"name": "First"}], ids=["no-label", "label"])
def test_replaying_a_named_provider_add_owns_the_saved_id(
    arm: str, label: dict[str, Json]
) -> None:
    ref = f"deviceSettings:dns:{arm}"
    doc: Json = {
        "segments": {"Global": {"dns": {arm: {"First": {"_op": "add", **label}}}}}
    }
    first = _plan_document(arm, _stored(arm, []), doc, [])
    assert first.rows.added == {RowKey(ref, FIRST, 0)}
    assert _arm(first, arm) == [{"ref": ref, "logicalId": FIRST, **label}]
    rows: list[Json] = [_row(ref, FIRST, 41, "First")]
    replay = _plan_document(arm, first.payload, {}, rows, before=doc)
    assert replay.rows.removed == {RowKey(ref, FIRST, 0)}
    assert _arm(replay, arm) == []


def test_a_named_provider_add_refuses_a_direct_duplicate() -> None:
    doc: Json = {
        "segments": {"Global": {"dns": {"privateProviders": {"First": {"_op": "add"}}}}}
    }
    stored = _stored("privateProviders", [{"ref": PRIVATE, "logicalId": FIRST}])
    with pytest.raises(DocumentError) as raised:
        _ = _plan_document(
            "privateProviders",
            stored,
            doc,
            [_row(PRIVATE, FIRST, 41, "First")],
        )
    assert raised.value.rule == "exists"


def test_catalog_name_edits_saved_dns_provider_without_a_stored_label() -> None:
    sibling: Json = {"ref": PRIVATE, "logicalId": SECOND, "name": "Other display label"}
    other_row = _row(PRIVATE, SECOND, 42, "Second")
    added: Json = {
        "segments": {"Global": {"dns": {"privateProviders": {"First": {"_op": "add"}}}}}
    }
    first = _plan_document(
        "privateProviders", _stored("privateProviders", [sibling]), added, [other_row]
    )
    assert _arm(first, "privateProviders") == [
        sibling,
        {"ref": PRIVATE, "logicalId": FIRST},
    ]
    rows: list[Json] = [other_row, _row(PRIVATE, FIRST, 41, "First")]
    edit: Json = {
        "segments": {
            "Global": {"dns": {"privateProviders": {"First": {"name": "Local label"}}}}
        }
    }
    edited = _plan_document("privateProviders", first.payload, edit, rows, before=added)
    assert _arm(edited, "privateProviders") == [
        sibling,
        {"ref": PRIVATE, "logicalId": FIRST, "name": "Local label"},
    ]
    assert edited.refs == {PRIVATE: rows}

    omitted = _plan_document("privateProviders", edited.payload, {}, rows, before=edit)
    assert _arm(omitted, "privateProviders") == [sibling]
    assert omitted.refs == {PRIVATE: [other_row]}
