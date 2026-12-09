import uuid
from typing import Any, cast

import pytest
from pyvelo.engine.diff import Set
from pyvelo.engine.document import Context, plan_edits, read_document
from pyvelo.engine.export import named
from pyvelo.engine.json import Json
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from ui_bases import ui_module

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
    document = _without_logical_id(named(QOS, stored, EDGE_QOS), by_id=by_id)
    reading = read_document(QOS, document, stored, ctx=Context(EDGE_QOS, names=LOOKUP))
    assert plan_edits(QOS, stored, reading, EDGE_QOS) == ()


def test_a_stored_logical_id_the_record_does_not_hold_is_set_to_the_record_s() -> None:
    stored = _stored(uuid.UUID(int=99))
    document = _without_logical_id(named(QOS, stored, EDGE_QOS), by_id=False)
    reading = read_document(QOS, document, stored, ctx=Context(EDGE_QOS, names=LOOKUP))
    edits = plan_edits(QOS, stored, reading, EDGE_QOS)
    assert [e.after for e in edits if isinstance(e, Set)] == [str(GUEST.logical_id)]
