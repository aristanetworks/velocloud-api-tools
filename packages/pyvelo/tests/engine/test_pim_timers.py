from collections.abc import Callable
from typing import cast

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.engine.diff import Set
from pyvelo.engine.document import Context, plan_edits, read_document, target
from pyvelo.engine.export import named
from pyvelo.engine.json import Json
from pyvelo.engine.places import Scope
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import schema_of

DS = schema_of(DeviceSettingsData)
PROFILE = Scope("profile", "deviceSettings")


def _segment(multicast: Json) -> Json:
    segment: Json = {"segmentId": 0, "name": "Global Segment"}
    return {"segments": [{"segment": segment, "multicast": multicast}]}


def _interface(multicast: Json) -> Json:
    return {"routedInterfaces": [{"name": "GE3", "multicast": multicast}]}


def _network(multicast: Json) -> Json:
    return {"lan": {"networks": [{"vlanId": 1, "name": "C", "multicast": multicast}]}}


def _segment_doc(multicast: Json) -> Json:
    return {"segments": {"Global Segment": {"multicast": multicast}}}


def _interface_doc(multicast: Json) -> Json:
    return {"routedInterfaces": {"GE3": {"multicast": multicast}}}


def _network_doc(multicast: Json) -> Json:
    return {"lan": {"networks": {"1": {"multicast": multicast}}}}


def _segment_held(value: Json) -> dict[str, Json]:
    segments = cast("dict[str, list[dict[str, dict[str, Json]]]]", value)["segments"]
    return segments[0].get("multicast", {})


def _interface_held(value: Json) -> dict[str, Json]:
    items = cast("dict[str, list[dict[str, dict[str, Json]]]]", value)
    found = items.get("routedInterfaces") or items["routed_interfaces"]
    return found[0].get("multicast", {})


def _network_held(value: Json) -> dict[str, Json]:
    lan = cast("dict[str, dict[str, list[dict[str, dict[str, Json]]]]]", value)["lan"]
    return lan["networks"][0].get("multicast", {})


type _Place = tuple[
    Callable[[Json], Json], Callable[[Json], Json], Callable[[Json], dict[str, Json]]
]

SEGMENT: _Place = (_segment, _segment_doc, _segment_held)
INTERFACE: _Place = (_interface, _interface_doc, _interface_held)
NETWORK: _Place = (_network, _network_doc, _network_held)
SEGMENT_TIMERS = [("pimKeepAliveTimerSeconds", 210), ("pimPruneIntervalSeconds", 60)]
INTERFACE_TIMERS = [
    ("igmpHostQueryIntervalSeconds", 125),
    ("igmpMaxQueryResponse", 10),
    ("pimHelloTimerSeconds", 30),
]
TIMERS = [
    *((SEGMENT, wire, default) for wire, default in SEGMENT_TIMERS),
    *(
        (place, wire, default)
        for place in (INTERFACE, NETWORK)
        for wire, default in INTERFACE_TIMERS
    ),
]
DEAD = [
    (SEGMENT, "igmpHostQueryIntervalSeconds"),
    (SEGMENT, "igmpMaxQueryResponse"),
    *(
        (place, wire)
        for place in (INTERFACE, NETWORK)
        for wire in ("pimKeepAliveTimerSeconds", "pimPruneIntervalSeconds")
    ),
]


def _stored(place: _Place, wire: str, value: Json) -> Json:
    return place[0]({wire: value})


def _written(
    place: _Place, wire: str, stored: Json, value: Json
) -> tuple[Json, tuple[object, ...]]:
    ctx = Context(PROFILE)
    document = place[1]({wire: value})
    written = target(DS, document, stored, ctx=ctx)
    reading = read_document(DS, document, stored, ctx=ctx)
    return place[2](written)[wire], plan_edits(DS, stored, reading, PROFILE)


@pytest.mark.parametrize(("place", "wire", "default"), TIMERS)
@pytest.mark.parametrize("held", ["null", "default"])
@pytest.mark.parametrize("stated", ["null", "default"])
def test_a_null_timer_and_its_default_are_one_value(
    place: _Place, wire: str, default: int, held: str, stated: str
) -> None:
    stored_value = None if held == "null" else default
    stored = _stored(place, wire, stored_value)
    value = None if stated == "null" else default
    assert _written(place, wire, stored, value) == (stored_value, ())


@pytest.mark.parametrize(("place", "wire", "default"), TIMERS)
def test_a_timer_changed_to_its_default_is_written_as_null(
    place: _Place, wire: str, default: int
) -> None:
    stored = _stored(place, wire, 300)
    held, edits = _written(place, wire, stored, default)
    assert held is None
    assert [(e.before, e.after) for e in edits if isinstance(e, Set)] == [(300, None)]


@pytest.mark.parametrize(("place", "wire", "default"), TIMERS)
@pytest.mark.parametrize("held", [None, "default"])
def test_an_export_states_no_timer_at_its_default(
    place: _Place, wire: str, default: int, held: str | None
) -> None:
    stored = _stored(place, wire, None if held is None else default)
    exported = named(DS, stored, PROFILE)
    assert place[2](exported) == {}


@pytest.mark.parametrize(("place", "wire", "default"), TIMERS)
def test_a_timer_away_from_its_default_is_written_and_exported(
    place: _Place, wire: str, default: int
) -> None:
    stored = _stored(place, wire, None)
    assert _written(place, wire, stored, default + 1)[0] == default + 1
    exported = named(DS, _stored(place, wire, default + 1), PROFILE)
    assert list(place[2](exported).values()) == [default + 1]


@pytest.mark.parametrize(("place", "wire"), DEAD)
def test_a_timer_the_edge_ignores_is_dead(place: _Place, wire: str) -> None:
    stored = _stored(place, wire, None)
    with pytest.raises(DocumentError) as raised:
        _ = _written(place, wire, stored, 7)
    assert raised.value.rule == "dead_field"


def _replaced_rows(wire: str, value: Json) -> list[tuple[Json, Json]]:
    multicast: Json = {wire: value}
    return [
        (
            _interface(multicast),
            {
                "routedInterfaces": {
                    "GE3": {"_op": "replace", "name": "GE3", "multicast": multicast}
                }
            },
        ),
        (
            _network(multicast),
            {
                "lan": {
                    "networks": {
                        "1": {
                            "_op": "replace",
                            "vlanId": 1,
                            "name": "C",
                            "multicast": multicast,
                        }
                    }
                }
            },
        ),
    ]


@pytest.mark.parametrize(
    "wire", ["pimKeepAliveTimerSeconds", "pimPruneIntervalSeconds"]
)
@pytest.mark.parametrize("value", [None, 7])
def test_a_dead_timer_restated_in_a_replaced_row_is_no_change(
    wire: str, value: Json
) -> None:
    for stored, document in _replaced_rows(wire, value):
        reading = read_document(DS, document, stored, ctx=Context(PROFILE))
        assert plan_edits(DS, stored, reading, PROFILE) == ()


@pytest.mark.parametrize(
    "wire", ["pimKeepAliveTimerSeconds", "pimPruneIntervalSeconds"]
)
def test_a_dead_timer_changed_in_a_replaced_row_is_refused(wire: str) -> None:
    stored_rows = _replaced_rows(wire, 7)
    changed_rows = _replaced_rows(wire, 8)
    for (stored, _), (_, document) in zip(stored_rows, changed_rows, strict=True):
        with pytest.raises(DocumentError) as raised:
            _ = read_document(DS, document, stored, ctx=Context(PROFILE))
        assert raised.value.rule == "dead_field"
