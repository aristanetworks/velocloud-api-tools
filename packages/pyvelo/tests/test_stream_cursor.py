import json
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import JsonValue
from pyvelo.client import StreamCursorError, VcoClient
from pyvelo.client._stream_cursor import (
    SeenEvent,
    StreamCursor,
    _opened,  # pyright: ignore[reportPrivateUsage] (the compact form)
    _sealed,  # pyright: ignore[reportPrivateUsage] (the compact form)
)
from pyvelo.client.enums.event import EventType
from pyvelo.core.filters import Condition, F, Filter

_HOST = "vco.example.net"
_OTHER_HOST = "vco2.example.net"
_START = datetime(2026, 12, 1, 9, 30, 0, tzinfo=UTC)
_CLIENT = VcoClient(_HOST, "test-token")
_COMPACT_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_."
)


def _full_cursor() -> StreamCursor:
    return StreamCursor.events(
        _CLIENT,
        start=_START,
        enterprise_id=7,
        event_types=(EventType.LINK_DEAD, "EDGE_DOWN"),
        filters=(
            F.edge_id.in_([3, 4]) & ((F.severity == "ALERT") | F.message.is_null())
        ),
    ).advance(
        through=_START + timedelta(minutes=5),
        last_id=48_211,
        repair_through=_START + timedelta(minutes=3),
        seen=(
            SeenEvent(uuid.UUID(int=3), _START + timedelta(minutes=4, seconds=7)),
            SeenEvent(uuid.UUID(int=1), _START + timedelta(minutes=3)),
            SeenEvent(uuid.UUID(int=2), _START + timedelta(minutes=3)),
        ),
        window=timedelta(minutes=7),
    )


def _with(cursor: StreamCursor, **fields: object) -> StreamCursor:
    return StreamCursor.model_validate(cursor.model_dump() | fields)


def _payload(compact: str) -> dict[str, JsonValue]:
    return json.loads(_opened(compact))


def _edited_json(cursor: StreamCursor, **changes: JsonValue) -> str:
    return json.dumps(json.loads(cursor.to_json()) | changes)


def _edited_compact(cursor: StreamCursor, **changes: JsonValue) -> str:
    return _sealed(json.dumps(_payload(cursor.to_compact()) | changes).encode())


type _Form = tuple[
    Callable[..., str],
    Callable[[str], StreamCursor],
    Callable[[StreamCursor], str],
]

_FORMS: list[_Form] = [
    (_edited_json, StreamCursor.from_json, StreamCursor.to_json),
    (_edited_compact, StreamCursor.from_compact, StreamCursor.to_compact),
]
_FORM_IDS = ["json", "compact"]


@pytest.mark.parametrize("form", _FORMS, ids=_FORM_IDS)
def test_every_field_survives_a_round_trip(form: _Form) -> None:
    _, load, dump = form
    cursor = _full_cursor()

    loaded = load(dump(cursor))

    assert loaded == cursor
    assert dump(loaded) == dump(cursor)
    assert hash(loaded) == hash(cursor)
    assert loaded.event_types == (EventType.LINK_DEAD, EventType.EDGE_DOWN)
    assert {type(event_type) for event_type in loaded.event_types or ()} == {EventType}


def test_each_form_reads_back_to_the_same_other_form() -> None:
    cursor = _full_cursor()

    assert StreamCursor.from_json(cursor.to_json()).to_compact() == cursor.to_compact()
    assert StreamCursor.from_compact(cursor.to_compact()).to_json() == cursor.to_json()


def test_the_json_form_is_readable_and_is_the_cursor_text() -> None:
    cursor = _full_cursor()

    payload = json.loads(cursor.to_json())

    assert str(cursor) == cursor.to_json()
    assert payload["window"] == "PT7M"
    assert payload["seen"] == {
        "2026-12-01T09:33:00Z": [str(uuid.UUID(int=1)), str(uuid.UUID(int=2))],
        "2026-12-01T09:34:07Z": [str(uuid.UUID(int=3))],
    }
    assert set(cursor.to_compact()) <= _COMPACT_CHARS


def test_seen_events_are_kept_once_oldest_first() -> None:
    cursor = _full_cursor()

    assert [event.logical_id.int for event in cursor.seen] == [1, 2, 3]
    assert _with(cursor, seen=cursor.seen * 2) == cursor


def test_a_thousand_seen_events_fit_in_a_short_compact_form() -> None:
    seen = tuple(
        SeenEvent(uuid.uuid4(), _START + timedelta(minutes=3, seconds=n % 100))
        for n in range(1000)
    )

    compact = _with(_full_cursor(), seen=seen).to_compact()

    assert len(compact) < 26_000
    assert len(StreamCursor.from_compact(compact).seen) == 1000


def test_a_new_cursor_starts_at_the_next_whole_second_with_nothing_seen() -> None:
    cursor = StreamCursor.events(
        _CLIENT,
        event_types=[EventType.EDGE_DOWN],
        start=_START + timedelta(microseconds=1),
    )

    assert cursor.through == cursor.repair_through == _START + timedelta(seconds=1)
    assert (cursor.vco, cursor.enterprise_id, cursor.last_id, cursor.seen) == (
        _CLIENT.vco_fingerprint,
        None,
        None,
        (),
    )
    assert cursor.window == timedelta(hours=1)
    assert cursor.event_types == ("EDGE_DOWN",)
    assert StreamCursor.from_json(cursor.to_json()) == cursor


def test_a_new_cursor_starts_now_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("pyvelo.client._stream_cursor.utc_now", lambda: _START)

    assert StreamCursor.events(_CLIENT).through == _START


def test_neither_form_holds_the_host() -> None:
    cursor = StreamCursor.events(_CLIENT, start=_START)

    assert _HOST not in cursor.to_json()
    assert _HOST not in _opened(cursor.to_compact()).decode()
    assert _HOST not in _CLIENT.vco_fingerprint


@pytest.mark.parametrize(
    ("enterprise_id", "event_types", "filters", "start"),
    [
        (None, [], None, _START),
        (None, None, F.edge_id > 3, _START),
        (None, None, F.edge_id == 0, _START),
        (None, None, F.no_such_field == 1, _START),
        (0, None, None, _START),
        (None, None, None, _START.replace(tzinfo=None)),
    ],
)
def test_a_new_cursor_refuses_a_bad_scope_or_start(
    enterprise_id: int | None,
    event_types: list[str] | None,
    filters: Filter | None,
    start: datetime,
) -> None:
    with pytest.raises(ValueError):  # noqa: PT011 (each case has its own message)
        StreamCursor.events(
            _CLIENT,
            enterprise_id,
            event_types=event_types,
            filters=filters,
            start=start,
        )


def test_a_cursor_built_directly_has_its_scope_checked() -> None:
    with pytest.raises(ValueError, match="edge_id"):
        _with(_full_cursor(), filters=F.edge_id > 3)


def _flipped(text: str, at: int) -> str:
    return text[:at] + ("A" if text[at] != "A" else "B") + text[at + 1 :]


@pytest.mark.parametrize(
    "compact",
    [
        "",
        "not a cursor",
        "abc",
        "!!!.???",
        _full_cursor().to_compact().partition(".")[0],
        _full_cursor().to_compact()[:-3],
        _flipped(_full_cursor().to_compact(), 20),
        _flipped(_full_cursor().to_compact(), -2),
    ],
)
def test_a_changed_or_malformed_compact_form_is_refused(compact: str) -> None:
    with pytest.raises(StreamCursorError):
        StreamCursor.from_compact(compact)


@pytest.mark.parametrize(
    "text", ["", "not json", "[1, 2]", _full_cursor().to_json()[:-3]]
)
def test_malformed_json_is_refused(text: str) -> None:
    with pytest.raises(StreamCursorError):
        StreamCursor.from_json(text)


@pytest.mark.parametrize("form", _FORMS, ids=_FORM_IDS)
@pytest.mark.parametrize("version", [2, 0, "1", None, True, 1.0])
def test_another_format_version_is_refused(form: _Form, version: JsonValue) -> None:
    edited, load, _ = form
    with pytest.raises(StreamCursorError, match="format"):
        load(edited(_full_cursor(), version=version))


@pytest.mark.parametrize("form", _FORMS, ids=_FORM_IDS)
def test_an_unknown_kind_is_refused(form: _Form) -> None:
    edited, load, _ = form
    with pytest.raises(StreamCursorError, match="kind 'flows'"):
        load(edited(_full_cursor(), kind="flows"))


@pytest.mark.parametrize("form", _FORMS, ids=_FORM_IDS)
@pytest.mark.parametrize(
    "changes",
    [
        {"vco": "vco.example.net"},
        {"enterprise_id": 0},
        {"event_types": []},
        {"filters": {"field": "edge_id", "op": ">", "value": 3}},
        {"filters": {"field": "edge_id", "op": "like", "value": 3}},
        {"through": "2026-12-01T09:30:00"},
        {"through": "2026-12-01T09:30:00.500000Z"},
        {"repair_through": "2026-12-01T09:40:00Z"},
        {"last_id": -1},
        {"last_id": "48211"},
        {"last_id": True},
        {"seen": {"2026-12-01T09:33:00Z": ["not-an-id"]}},
        {"seen": [["not-an-id", "2026-12-01T09:33:00Z"]]},
        {"window": "PT59S"},
        {"window": "P1DT1S"},
        {"window": 90.5},
        {"window": "an hour"},
        {"position": 1},
    ],
)
def test_a_cursor_that_cannot_be_used_is_refused(
    form: _Form, changes: dict[str, JsonValue]
) -> None:
    edited, load, _ = form
    with pytest.raises(StreamCursorError):
        load(edited(_full_cursor(), **changes))


def test_a_cursor_refuses_seen_events_before_its_repair_point() -> None:
    cursor = _full_cursor()
    created = _START + timedelta(minutes=2, seconds=59)
    seen = (SeenEvent(uuid.UUID(int=9), created),)
    with pytest.raises(ValueError, match="seen events"):
        _ = _with(cursor, seen=seen)
    second = created.strftime("%Y-%m-%dT%H:%M:%SZ")
    with pytest.raises(StreamCursorError):
        _ = StreamCursor.from_json(
            _edited_json(cursor, seen={second: [str(uuid.UUID(int=9))]})
        )


def test_a_compact_form_holding_no_object_is_refused() -> None:
    with pytest.raises(StreamCursorError):
        StreamCursor.from_compact(_sealed(b'["not", "an", "object"]'))


def test_a_cursor_is_refused_by_a_client_of_another_vco() -> None:
    loaded = StreamCursor.from_compact(
        StreamCursor.events(_CLIENT, start=_START).to_compact()
    )

    with pytest.raises(StreamCursorError, match="another VCO"):
        loaded.check_vco(VcoClient(_OTHER_HOST, "test-token"))
    loaded.check_vco(VcoClient("VCO.Example.NET.:443", "test-token"))


def test_cursor_filter_is_an_immutable_snapshot() -> None:
    condition = F.edge_id.in_([1])
    cursor = StreamCursor.events(_CLIENT, filters=condition, start=_START)
    saved = {cursor}
    original = cursor.to_json()
    assert isinstance(condition.value, list)
    condition.value.append(2)
    assert cursor.to_json() == original
    exposed = cursor.filters
    assert isinstance(exposed, Condition)
    assert isinstance(exposed.value, list)
    exposed.value.append(3)
    assert cursor.to_json() == original
    assert cursor in saved


@pytest.mark.parametrize("single", ["EDGE_DOWN", EventType.EDGE_DOWN])
def test_single_event_type(single: str) -> None:
    cursor = StreamCursor.events(_CLIENT, event_types=single)
    assert cursor.event_types == (EventType.EDGE_DOWN,)


def test_conflicting_seen_times_are_refused() -> None:
    cursor = _full_cursor()
    other = SeenEvent(cursor.seen[0].logical_id, cursor.through)
    with pytest.raises(ValueError, match="conflicting"):
        _with(cursor, seen=(*cursor.seen, other))
