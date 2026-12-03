from collections import Counter
from typing import Final, cast

from hypothesis import event, given
from hypothesis import strategies as st
from pyvelo.engine.derive import (
    RowKey,
    client_refs,
    derive,
    plan_rows,
    rows_sent,
)
from pyvelo.engine.json import Json, copy_json, is_dict, is_list, same_json
from pyvelo.engine.schema import MODULE_ROOTS, Object, schema_of

from .laws import judged
from .strategies import LAW_MODULES, PROPERTY_SETTINGS, raw_and_edits
from .test_derive import SEGMENT_IDS, route_configs

OTHER: Final = "deviceSettings:wssIntegration"
OFFSET: Final = 500


def key_of(name: str, row: Json) -> RowKey | None:
    if not is_dict(row):
        return None
    logical_id, object_id = row.get("logicalId"), row.get("segmentObjectId")
    if not isinstance(logical_id, str) or not isinstance(object_id, int):
        return None
    return RowKey(name, logical_id.lower(), object_id - OFFSET)


def row_of(key: RowKey, serial: int) -> Json:
    return {
        "ref": key.ref,
        "logicalId": key.logical_id,
        "segmentObjectId": key.segment_id + OFFSET,
        "id": serial,
    }


def _seeded(draw: st.DrawFn, value: Json) -> Json:
    entries = value.get("segments") if is_dict(value) else None
    for entry in entries if is_list(entries) else []:
        if not is_dict(entry):
            continue
        segment = entry.get("segment")
        if is_dict(segment):
            segment["segmentId"] = draw(st.sampled_from(SEGMENT_IDS))
        for name in ("rules", "defaults"):
            held = entry.get(name)
            for rule in held if is_list(held) else []:
                if is_dict(rule) and draw(st.booleans()):
                    rule["action"] = draw(route_configs())
    return value


@st.composite
def cases(draw: st.DrawFn) -> tuple[Object, Json, Json, dict[str, Json]]:
    root = schema_of(MODULE_ROOTS[draw(st.sampled_from(LAW_MODULES))])
    read, payload = draw(raw_and_edits(root))
    read, payload = _seeded(draw, read), _seeded(draw, payload)
    keys = sorted(derive(root, read) | derive(root, payload))
    rows: dict[str, list[Json]] = {}
    serial = 0
    for key in keys:
        for _ in range(draw(st.integers(0, 2))):
            serial += 1
            rows.setdefault(key.ref, []).append(row_of(key, serial))
    for _ in range(draw(st.integers(0, 2))):
        serial += 1
        rows.setdefault(OTHER, []).append({"logicalId": f"w{serial}", "id": serial})
    return root, read, payload, dict(rows)


def _sent_rows(rows: dict[str, Json]) -> Counter[str]:
    return Counter(
        repr((name, each))
        for name, held in rows.items()
        for each in (held if is_list(held) else [held])
    )


@PROPERTY_SETTINGS
@given(cases())
def test_e1_derive_reads_the_value_alone_in_every_law_module(
    case: tuple[Object, Json, Json, dict[str, Json]],
) -> None:
    root, value, _, rows = case
    judged()
    before = copy_json(value)
    assert derive(root, value) == derive(root, copy_json(value))
    assert same_json(value, before)
    planned = plan_rows(root, value, copy_json(value), rows, key_of)
    assert (planned.added, planned.removed) == (frozenset(), frozenset())
    event(f"keys: {min(len(derive(root, value)), 3)}")


@PROPERTY_SETTINGS
@given(cases())
def test_e2_rows_sent_are_the_rows_read_less_removed_plus_added(
    case: tuple[Object, Json, Json, dict[str, Json]],
) -> None:
    root, read, payload, rows = case
    judged()
    planned = plan_rows(root, read, payload, rows, key_of)
    assert planned.added == derive(root, payload) - derive(root, read)
    assert planned.removed == derive(root, read) - derive(root, payload)

    def build(key: RowKey) -> Json:
        return {**cast("dict[str, Json]", row_of(key, -1)), "built": True}

    sent = rows_sent(rows, planned, key_of, build)
    held = {
        key
        for name, each in rows.items()
        for row in (each if is_list(each) else [each])
        if (key := key_of(name, row)) is not None
    }
    dropped = [
        (key, row)
        for name, each in rows.items()
        for row in (each if is_list(each) else [each])
        if (key := key_of(name, row)) is not None and key in planned.removed
    ]
    assert sent.dropped == tuple(dropped)
    expected = _sent_rows(rows)
    for key, row in dropped:
        expected[repr((key.ref, row))] -= 1
    for key in sorted(planned.added - held):
        expected[repr((key.ref, build(key)))] += 1
    assert _sent_rows(sent.rows) == +expected
    assert {k for k, _ in sent.built} == planned.added - held
    assert set(sent.rows) - set(rows) <= {k.ref for k in planned.added}
    assert client_refs(root) >= {k.ref for k in planned.added | planned.removed}
    event(f"added {min(len(planned.added), 2)}, removed {min(len(planned.removed), 2)}")
