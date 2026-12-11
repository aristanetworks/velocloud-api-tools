import uuid
from typing import Any, cast

import pytest
from pyvelo.engine.document import Context, plan_edits, read_document
from pyvelo.engine.export import named
from pyvelo.engine.json import Json
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from ui_bases import ui_module

from .document_support import profile_for
from .test_names import GUEST, LOOKUP

QOS = schema_of(MODULE_ROOTS["QOS"])
EDGE_QOS = Scope("edge", "QOS")


def _stored(logical_id: uuid.UUID | None) -> Json:
    descriptor: dict[str, Json] = {
        "segmentId": GUEST.segment_id,
        "name": GUEST.name,
        "type": GUEST.type_.value,
    }
    if logical_id is not None:
        descriptor["segmentLogicalId"] = str(logical_id)
    entry = ui_module("QOS", layer="edge")["segments"][0]
    return cast("Json", {"segments": [{**entry, "segment": descriptor}]})


def _without_logical_id(document: Json, *, by_id: bool) -> Json:
    held = cast("dict[str, Any]", document)
    segment = held["segments"][0]["segment"]
    _ = segment.pop("segment_logical_id", None)
    if by_id:
        segment["segment_id"] = GUEST.segment_id
    return document


@pytest.mark.parametrize("by_id", [False, True])
def test_a_complete_document_leaving_out_the_logical_id_reads_the_segment_record(
    *, by_id: bool
) -> None:
    stored = _stored(GUEST.logical_id)
    document = _without_logical_id(
        named(QOS, stored, EDGE_QOS, profile=profile_for(EDGE_QOS)), by_id=by_id
    )
    reading = read_document(QOS, document, stored, ctx=Context(EDGE_QOS, names=LOOKUP))
    assert plan_edits(QOS, stored, reading, EDGE_QOS) == ()


@pytest.mark.parametrize("logical_id", [str(uuid.UUID(int=99)), None])
def test_a_left_out_logical_id_of_a_stored_segment_reads_its_stored_value(
    logical_id: str | None,
) -> None:
    stored = _stored(GUEST.logical_id)
    descriptor = cast("dict[str, Any]", stored)["segments"][0]["segment"]
    descriptor["segmentLogicalId"] = logical_id
    document = _without_logical_id(
        named(QOS, stored, EDGE_QOS, profile=profile_for(EDGE_QOS)), by_id=False
    )
    reading = read_document(QOS, document, stored, ctx=Context(EDGE_QOS, names=LOOKUP))
    assert plan_edits(QOS, stored, reading, EDGE_QOS) == ()


@pytest.mark.parametrize("by_id", [False, True])
def test_a_left_out_logical_id_of_a_segment_not_yet_stored_reads_the_record(
    *, by_id: bool
) -> None:
    stored = _stored(GUEST.logical_id)
    document = _without_logical_id(
        named(QOS, stored, EDGE_QOS, profile=profile_for(EDGE_QOS)), by_id=by_id
    )
    ctx = Context(EDGE_QOS, names=LOOKUP)
    reading = read_document(QOS, document, {"segments": []}, ctx=ctx)
    (added,) = cast("Any", reading.value)["segments"]
    assert added["segment"]["segmentLogicalId"] == str(GUEST.logical_id)


def test_a_stored_global_segment_with_a_null_logical_id_exports_to_no_change() -> None:
    descriptor: Json = {
        "segmentId": 0,
        "name": "Global Segment",
        "type": "REGULAR",
        "segmentLogicalId": None,
    }
    stored: Json = {"segments": [{"segment": descriptor, "rules": []}]}
    ctx = Context(EDGE_QOS, names=LOOKUP)
    exported = named(QOS, stored, EDGE_QOS, names=LOOKUP, profile=profile_for(EDGE_QOS))
    reading = read_document(QOS, exported, stored, ctx=ctx)
    assert plan_edits(QOS, stored, reading, EDGE_QOS) == ()


@pytest.mark.parametrize("logical_id", [str(uuid.UUID(int=99)), None])
def test_a_replaced_stored_segment_row_keeps_its_left_out_logical_id(
    logical_id: str | None,
) -> None:
    stored = _stored(GUEST.logical_id)
    descriptor = cast("dict[str, Any]", stored)["segments"][0]["segment"]
    descriptor["segmentLogicalId"] = logical_id
    document: Json = {"segments": {f'"{GUEST.name}"': {"_op": "replace"}}}
    reading = read_document(QOS, document, stored, ctx=Context(EDGE_QOS, names=LOOKUP))
    (row,) = cast("Any", reading.value)["segments"]
    assert row["segment"]["segmentLogicalId"] == logical_id
