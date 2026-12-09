from typing import cast

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.engine.diff import Set
from pyvelo.engine.document import Context, plan_edits, read_document, target
from pyvelo.engine.export import named
from pyvelo.engine.json import Json
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import schema_of

DS = schema_of(DeviceSettingsData)
PROFILE = Scope("profile", "deviceSettings")
TIMERS = [("pimKeepAliveTimerSeconds", 210), ("pimPruneIntervalSeconds", 5)]


def _stored(wire: str, value: Json) -> Json:
    multicast: Json = {"enabled": False, wire: value}
    segment: Json = {"segmentId": 0, "name": "Global Segment"}
    return {"segments": [{"segment": segment, "multicast": multicast}]}


def _document(wire: str, value: Json) -> Json:
    return {"segments": {"Global Segment": {"multicast": {wire: value}}}}


def _multicast(value: Json) -> dict[str, Json]:
    segments = cast("dict[str, list[dict[str, dict[str, Json]]]]", value)["segments"]
    return segments[0]["multicast"]


def _written(wire: str, stored: Json, value: Json) -> tuple[Json, tuple[object, ...]]:
    ctx = Context(PROFILE)
    document = _document(wire, value)
    written = target(DS, document, stored, ctx=ctx)
    reading = read_document(DS, document, stored, ctx=ctx)
    return _multicast(written)[wire], plan_edits(DS, stored, reading, PROFILE)


@pytest.mark.parametrize(("wire", "default"), TIMERS)
@pytest.mark.parametrize("held", ["null", "default"])
@pytest.mark.parametrize("stated", ["null", "default"])
def test_a_null_timer_and_the_vco_default_are_one_value(
    wire: str, default: int, held: str, stated: str
) -> None:
    stored_value = None if held == "null" else default
    stored = _stored(wire, stored_value)
    value = None if stated == "null" else default
    assert _written(wire, stored, value) == (stored_value, ())


@pytest.mark.parametrize(("wire", "default"), TIMERS)
def test_a_timer_changed_to_the_vco_default_is_written_as_null(
    wire: str, default: int
) -> None:
    stored = _stored(wire, 300)
    held, edits = _written(wire, stored, default)
    assert held is None
    assert [(e.before, e.after) for e in edits if isinstance(e, Set)] == [(300, None)]


@pytest.mark.parametrize(("wire", "default"), TIMERS)
@pytest.mark.parametrize("held", [None, "default"])
def test_an_export_states_no_timer_at_the_vco_default(
    wire: str, default: int, held: str | None
) -> None:
    stored = _stored(wire, None if held is None else default)
    exported = named(DS, stored, PROFILE)
    assert _multicast(exported) == {}


@pytest.mark.parametrize(("wire", "default"), TIMERS)
def test_a_timer_away_from_the_default_is_written_and_exported(
    wire: str, default: int
) -> None:
    stored = _stored(wire, None)
    assert _written(wire, stored, default + 1)[0] == default + 1
    exported = named(DS, _stored(wire, default + 1), PROFILE)
    assert list(_multicast(exported).values()) == [default + 1]
