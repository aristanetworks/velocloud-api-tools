import pytest
from pyvelo.engine import roles
from pyvelo.engine.document import read_document
from pyvelo.engine.json import Json, copy_json
from pyvelo.engine.segment_ids import (
    UNBOUND,
    SegmentOf,
    entry_segment,
    global_if_unbound,
    has_wan_overlay,
    interface_segment,
    segment_of,
    segment_value,
    subinterface_segment,
)

from .backhaul_support import context
from .document_support import EDGE_QOS, QOS, qos, rules_of
from .test_backhaul import HUBS, web


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (0, 0),
        (3, 3),
        ("3", 3),
        (3.0, 3),
        (-1, UNBOUND),
        ("-1", UNBOUND),
        (-2, None),
        (True, None),
        ("x", None),
        ("٣", None),
        (1.5, None),
        (None, None),
    ],
)
def test_segment_value_reads_every_whole_number_form(
    value: Json, expected: SegmentOf
) -> None:
    result = segment_value(value)
    assert result == expected
    assert (result is UNBOUND) == (expected is UNBOUND)


def test_segment_of_takes_the_default_when_missing() -> None:
    assert segment_of({}) is None
    assert segment_of({}, UNBOUND) is UNBOUND
    assert segment_of(None, 0) == 0
    assert segment_of({"segmentId": "x"}, 0) is None


def test_an_interface_segment_folds_unbound_and_missing_to_global() -> None:
    assert interface_segment({"segmentId": -1}) == 0
    assert interface_segment({}) == 0
    assert interface_segment({"segmentId": "2"}) == 2
    assert interface_segment({"segmentId": True}) is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [(-1, 0), ("-1", 0), (-1.0, 0), (0, 0), ("2", 2), (-2, None), ("x", None)],
)
def test_global_if_unbound_folds_only_unbound_to_global(
    value: Json, expected: int | None
) -> None:
    assert global_if_unbound(value) == expected


@pytest.mark.parametrize(("parent", "expected"), [(-1, 0), (0, 0), (3, 3)])
def test_a_secondary_ip_takes_its_parents_segment(parent: int, expected: int) -> None:
    row: Json = {"segmentId": parent}
    assert subinterface_segment(row, {"subinterfaceType": "SECONDARY_IP"}) == expected
    wrong: Json = {"subinterfaceType": "SECONDARY_IP", "segmentId": 7}
    assert subinterface_segment(row, wrong) == expected


def test_a_sub_interface_keeps_its_own_segment() -> None:
    parent: Json = {"segmentId": 3}
    assert subinterface_segment(parent, {"segmentId": 2}) == 2
    assert subinterface_segment(parent, {"segmentId": -1}) is None
    assert subinterface_segment(parent, {}) is None


def test_a_segment_entry_is_never_unbound() -> None:
    assert entry_segment({"segment": {"segmentId": -1}}) is None
    assert entry_segment({"segment": {"segmentId": "-1"}}) is None
    assert entry_segment({"segment": {"segmentId": 1.0}}) == 1
    assert entry_segment({}) is None


@pytest.mark.parametrize(
    ("row", "expected"),
    [
        ({"segmentId": 0, "wanOverlay": "AUTO_DISCOVERED"}, True),
        ({"segmentId": -1, "wanOverlay": "DISABLED"}, False),
        ({"wanOverlay": "USER_DEFINED", "disabled": True}, False),
        ({"segmentId": -1}, False),
    ],
)
def test_wan_overlay_is_read_from_wan_overlay_not_the_segment(
    row: Json, *, expected: bool
) -> None:
    assert has_wan_overlay(row) is expected


@pytest.mark.parametrize("number", [0, "0", 0.0])
def test_a_stored_segment_number_reads_alike_in_reading_and_roles(
    number: Json,
) -> None:
    stored = qos()
    assert isinstance(stored, dict)
    segments = stored["segments"]
    assert isinstance(segments, list)
    entry = segments[0]
    assert isinstance(entry, dict)
    held = entry["segment"]
    assert isinstance(held, dict)
    held["segmentId"] = number
    body = web({"_op": "add", "match": {"appid": 5}, "network_service": HUBS})
    reading = read_document(QOS, body, copy_json(stored), ctx=context(EDGE_QOS))
    (rule,) = rules_of(reading.value)
    assert rule
    assert roles._segment(entry) == (  # pyright: ignore[reportPrivateUsage] (the role reader)
        0,
        "Global Segment",
    )
