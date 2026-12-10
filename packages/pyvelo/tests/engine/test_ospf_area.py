from typing import Any, NamedTuple, cast

import pytest
import ui_bases
from pyvelo.engine.document import Context, plan_edits, read_document, target
from pyvelo.engine.export import named
from pyvelo.engine.json import Json
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import DocumentError
from pyvelo.engine.repairs import (
    Repair,
    area_references,
    repair_document,
    stored_repairs,
)
from pyvelo.engine.schema import MODULE_ROOTS, schema_of

DEVICE = schema_of(MODULE_ROOTS["deviceSettings"])
EDGE = Scope("edge", "deviceSettings")
ROUTED_AREA = Path(
    (
        FieldStep("routedInterfaces"),
        ItemStep("GE3"),
        FieldStep("ospf"),
        FieldStep("area"),
    )
)


def _stored(*area: int) -> Json:
    data = ui_bases.ui_module("deviceSettings", layer="edge")
    for row in data["routedInterfaces"]:
        if row["name"] == "GE3":
            row["ospf"] = {**row["ospf"], "enabled": True, "area": list(area)}
            row["override"] = True
    return data


def _routed(ospf: Json) -> Json:
    return {"routed_interfaces": {"GE3": {"ospf": ospf}}}


def _refusal(document: Json, stored: Json) -> DocumentError:
    with pytest.raises(DocumentError) as raised:
        _ = read_document(DEVICE, document, stored, ctx=Context(EDGE))
    return raised.value


@pytest.mark.parametrize(
    "document",
    [
        _routed({"area": [1, 2]}),
        _routed({"_exact": {"enabled": True, "area": [1, 2]}}),
        {"routed_interfaces": [{"name": "GE3", "ospf": {"area": [1, 2]}}]},
    ],
)
def test_a_routed_interface_stating_two_areas_is_refused(document: Json) -> None:
    error = _refusal(document, _stored(1))
    assert (error.rule, error.path) == ("invalid", ROUTED_AREA)
    assert error.data == {"type": "too_long", "max_length": 1}


def test_a_loopback_stating_two_areas_is_refused() -> None:
    document: Json = {
        "loopback_interfaces": {
            "LO1": {"cidr_ip": "10.0.0.1", "ospf": {"area": [1, 2]}}
        }
    }
    error = _refusal(document, ui_bases.ui_module("deviceSettings", layer="edge"))
    assert error.rule == "invalid"
    assert error.path == Path(
        (
            FieldStep("loopbackInterfaces"),
            EntryStep("LO1"),
            FieldStep("ospf"),
            FieldStep("area"),
        )
    )
    assert error.data == {"type": "too_long", "max_length": 1}


def test_one_area_is_read() -> None:
    stored = _stored(1)
    reading = read_document(DEVICE, _routed({"area": [2]}), stored, ctx=Context(EDGE))
    assert plan_edits(DEVICE, stored, reading, EDGE) != ()


@pytest.mark.parametrize(
    "document",
    [
        _routed({"enabled": False}),
        _routed({"area": [1, 2]}),
        {"routed_interfaces": {"GE3": {"description": "uplink"}}},
    ],
)
def test_two_stored_areas_are_read_as_stored(document: Json) -> None:
    stored = _stored(1, 2)
    reading = read_document(DEVICE, document, stored, ctx=Context(EDGE))
    edits = plan_edits(DEVICE, stored, reading, EDGE)
    assert all(
        edit.path.steps[: len(ROUTED_AREA.steps)] != ROUTED_AREA.steps for edit in edits
    )


def test_two_stored_areas_may_be_replaced_by_one() -> None:
    stored = _stored(1, 2)
    reading = read_document(DEVICE, _routed({"area": [3]}), stored, ctx=Context(EDGE))
    assert plan_edits(DEVICE, stored, reading, EDGE) != ()


PROFILE = Scope("profile", "deviceSettings")
GLOBAL: Json = {"segmentId": 0, "name": "Global Segment"}
SEGMENT_AREA = Path(
    (
        FieldStep("segments"),
        AtStep(0),
        FieldStep("ospf"),
        FieldStep("areas"),
        AtStep(0),
        FieldStep("id"),
    )
)
LIST_AREA = Path(
    (FieldStep("routedInterfaces"), AtStep(0), FieldStep("ospf"), FieldStep("area"))
)
LOOPBACK_AREA = Path(
    (
        FieldStep("loopbackInterfaces"),
        EntryStep("LO1"),
        FieldStep("ospf"),
        FieldStep("area"),
    )
)
LAN_AREA = Path(
    (
        FieldStep("lan"),
        FieldStep("networks"),
        AtStep(0),
        FieldStep("ospf"),
        FieldStep("area"),
    )
)


def _held(scope: Scope, area: Json) -> Json:
    if scope.layer == "profile":
        ospf: Json = {"enabled": True, "areas": [{"id": area, "name": "a"}]}
        return {"segments": [{"segment": GLOBAL, "ospf": ospf}]}
    held: Json = {"enabled": True, "area": [area]}
    lan: Json = {"enabled": True, "area": area}
    return {
        "routedInterfaces": [{"name": "GE3", "ospf": held}],
        "loopbackInterfaces": {"LO1": {"cidrIp": "10.0.0.1", "ospf": held}},
        "lan": {"networks": [{"name": "n", "vlanId": 1, "ospf": lan}]},
    }


class Stating(NamedTuple):
    scope: Scope
    document: Json
    path: Path
    written: Json
    refused_at: Path
    listed: bool = False


def _stating(area: Json) -> list[Stating]:
    segment: Json = {
        '"Global Segment"': {"ospf": {"areas": [{"id": area, "name": "a"}]}}
    }

    def loopback(given: Json) -> Json:
        return {"loopback_interfaces": {"LO1": {"ospf": {"area": given}}}}

    def lan(given: Json) -> Json:
        return {"lan": {"networks": {"n": {"ospf": {"area": given}}}}}

    routed_item = LIST_AREA.child(AtStep(0))
    loopback_item = LOOPBACK_AREA.child(AtStep(0))
    return [
        Stating(PROFILE, {"segments": segment}, SEGMENT_AREA, area, SEGMENT_AREA),
        Stating(EDGE, _routed({"area": area}), LIST_AREA, [area], routed_item),
        Stating(EDGE, loopback(area), LOOPBACK_AREA, [area], loopback_item),
        Stating(EDGE, lan(area), LAN_AREA, area, LAN_AREA),
        Stating(
            EDGE, _routed({"area": [area]}), LIST_AREA, [area], routed_item, listed=True
        ),
        Stating(
            EDGE, loopback([area]), LOOPBACK_AREA, [area], loopback_item, listed=True
        ),
        Stating(EDGE, lan([area]), LAN_AREA, area, LAN_AREA, listed=True),
    ]


def _at(value: Json, path: Path) -> Json:
    for step in path.steps:
        match step:
            case FieldStep(wire=key) | EntryStep(key=key):
                value = cast("dict[str, Json]", value)[str(key)]
            case AtStep(index=index):
                value = cast("list[Json]", value)[index]
            case _:
                raise AssertionError(step)
    return value


@pytest.mark.parametrize(("area", "other"), [(34, "0.0.0.7"), ("0.0.0.34", 7)])
@pytest.mark.parametrize("place", range(7))
def test_an_area_id_is_written_in_the_form_its_place_stores(
    place: int, area: Json, other: Json
) -> None:
    stating = _stating(area)[place]
    stored = _held(stating.scope, other)
    written = target(DEVICE, stating.document, stored, ctx=Context(stating.scope))
    assert _at(written, stating.path) == stating.written


@pytest.mark.parametrize("area", [34, "0.0.0.34"])
@pytest.mark.parametrize("place", range(7))
def test_an_area_id_stated_equal_to_the_stored_area_keeps_the_stored_form(
    place: int, area: Json
) -> None:
    stating = _stating(area)[place]
    stored = _held(stating.scope, area)
    written = target(DEVICE, stating.document, stored, ctx=Context(stating.scope))
    assert _at(written, stating.path) == _at(stored, stating.path)


@pytest.mark.parametrize("stored", [34, 7])
@pytest.mark.parametrize("place", range(7))
def test_an_area_id_stated_as_numeric_text_reads_as_the_number(
    place: int, stored: int
) -> None:
    text, number = _stating("34")[place], _stating(34)[place]
    held = _held(text.scope, stored)
    ctx = Context(text.scope)
    assert plan_edits(
        DEVICE, held, read_document(DEVICE, text.document, held, ctx=ctx), text.scope
    ) == plan_edits(
        DEVICE, held, read_document(DEVICE, number.document, held, ctx=ctx), text.scope
    )


@pytest.mark.parametrize(
    "area",
    [
        "x",
        -1,
        2**32,
        "1.2.3",
        "0.0.0.05",
        "256.0.0.1",
        "0.0.0.1 ",
        " 34",
        "34 ",
        "+34",
        "034",
        "1_000",
        3.0,
    ],
)
@pytest.mark.parametrize("place", range(7))
def test_an_area_id_neither_a_number_nor_a_dotted_quad_is_refused(
    place: int, area: Json
) -> None:
    stating = _stating(area)[place]
    stored = _held(stating.scope, 34)
    with pytest.raises(DocumentError) as raised:
        _ = read_document(DEVICE, stating.document, stored, ctx=Context(stating.scope))
    assert (raised.value.rule, raised.value.path) == ("invalid", stating.refused_at)


def _text_repairs(stored: Json, scope: Scope) -> list[Repair]:
    found = stored_repairs(DEVICE, stored, scope)
    return [r for r in found if r.kind == "number_as_text"]


@pytest.mark.parametrize("scope", [PROFILE, EDGE])
def test_an_area_id_stored_as_numeric_text_is_repaired_to_the_number(
    scope: Scope,
) -> None:
    stored = _held(scope, "34")
    found = _text_repairs(stored, scope)
    fixed = target(DEVICE, repair_document(DEVICE, found), stored, ctx=Context(scope))
    places = [s for s in _stating(34) if s.scope == scope and not s.listed]
    assert len(found) == len(places)
    for place in places:
        assert _at(fixed, place.path) == place.written
    assert _text_repairs(fixed, scope) == []


@pytest.mark.parametrize("area", [34, "0.0.0.34", "x"])
@pytest.mark.parametrize("scope", [PROFILE, EDGE])
def test_an_area_id_stored_as_a_number_a_dotted_quad_or_other_text_needs_no_repair(
    scope: Scope, area: Json
) -> None:
    assert _text_repairs(_held(scope, area), scope) == []


def test_a_bare_text_area_is_repaired_to_the_number_in_a_list() -> None:
    stored: Json = {
        "routedInterfaces": [{"name": "GE3", "ospf": {"enabled": True, "area": "34"}}]
    }
    (found,) = _text_repairs(stored, EDGE)
    assert (found.path, found.reason) == (ROUTED_AREA, {"text": "34"})
    fixed = target(DEVICE, repair_document(DEVICE, [found]), stored, ctx=Context(EDGE))
    assert _at(fixed, LIST_AREA) == [34]
    assert _text_repairs(fixed, EDGE) == []


def _area_repairs(stored: Json) -> list[Repair]:
    found = stored_repairs(DEVICE, stored, PROFILE)
    return [r for r in found if r.kind in {"invalid_area", "number_as_text"}]


def _segment(v4: list[Json], v6: list[Json]) -> Json:
    ospf: Json = {
        "enabled": True,
        "areas": [{"id": a, "name": ""} for a in v4],
        "v6Detail": {"enabled": True, "areas": [{"id": a, "name": ""} for a in v6]},
    }
    return {"segments": [{"segment": GLOBAL, "ospf": ospf}]}


def _areas(held: Json, *steps: str) -> list[Json]:
    (segment,) = cast(
        "list[dict[str, Json]]", cast("dict[str, Json]", held)["segments"]
    )
    found = segment["ospf"]
    for step in steps:
        found = cast("dict[str, Json]", found)[step]
    return [cast("dict[str, Json]", a)["id"] for a in cast("list[Json]", found)]


@pytest.mark.parametrize("bad", ["x", "0.0.0.1 ", -1, 2**32])
def test_a_stored_segment_area_with_an_invalid_id_is_removed(bad: Json) -> None:
    stored = _segment([bad, 1], [bad, "0.0.0.2"])
    found = _area_repairs(stored)
    assert [(r.kind, r.reason) for r in found] == [("invalid_area", {"id": bad})] * 2
    fixed = target(DEVICE, repair_document(DEVICE, found), stored, ctx=Context(PROFILE))
    assert _areas(fixed, "areas") == [1]
    assert _areas(fixed, "v6Detail", "areas") == ["0.0.0.2"]
    assert _area_repairs(fixed) == []


def test_a_stored_invalid_area_an_interface_names_is_held_back() -> None:
    stored = cast("dict[str, Json]", _segment(["x"], []))
    lan: Json = {"enabled": True, "area": "x"}
    stored["lan"] = {"networks": [{"name": "n", "vlanId": 1, "ospf": lan}]}
    (found,) = _area_repairs(stored)
    assert (found.kind, found.fix) == ("invalid_area", None)
    assert cast("dict[str, Json]", found.reason)["id"] == "x"
    assert "why" in cast("dict[str, Json]", found.reason)


def test_an_area_named_only_in_another_segment_is_removed() -> None:
    other: Json = {"segmentId": 1, "name": "Other"}
    ospf: Json = {"enabled": True, "areas": [{"id": "x", "name": ""}]}
    stored: Json = {
        "segments": [
            {"segment": GLOBAL, "ospf": ospf},
            {"segment": other, "ospf": ospf},
        ],
        "lan": {
            "networks": [
                {
                    "name": "n",
                    "vlanId": 1,
                    "segmentId": 1,
                    "ospf": {"enabled": True, "area": "x"},
                }
            ]
        },
    }
    removed, held = _area_repairs(stored)
    assert (removed.path.steps[:2], removed.reason) == (
        (FieldStep("segments"), ItemStep("Global Segment")),
        {"id": "x"},
    )
    assert removed.fix is not None
    assert (held.path.steps[:2], held.fix) == (
        (FieldStep("segments"), ItemStep("Other")),
        None,
    )


def test_the_places_naming_an_area_are_the_declared_references() -> None:
    interface = ("ospf.area", "v6Detail.ospf.area")
    routed = [
        f"{at}.{area}"
        for at in ("routedInterfaces[*]", "routedInterfaces[*].subinterfaces[*]")
        for area in interface
    ]
    expected = {
        *routed,
        *(f"models[*].{place}" for place in routed),
        *(f"loopbackInterfaces[*].{area}" for area in interface),
        *(f"lan.networks[*].{area}" for area in interface),
    }
    found = area_references()
    assert {module for module, _ in found} == {"deviceSettings"}
    assert {place for _, place in found} == expected


def test_a_stored_area_id_in_numeric_text_is_converted_not_removed() -> None:
    stored = _segment(["34"], ["35"])
    found = _area_repairs(stored)
    assert {r.kind for r in found} == {"number_as_text"}
    fixed = target(DEVICE, repair_document(DEVICE, found), stored, ctx=Context(PROFILE))
    assert (_areas(fixed, "areas"), _areas(fixed, "v6Detail", "areas")) == ([34], [35])


@pytest.mark.parametrize("area", [34, "0.0.0.34"])
def test_an_export_states_an_interface_area_bare(area: Json) -> None:
    held = cast("dict[str, Json]", _held(PROFILE, area))
    profile = cast("dict[str, Any]", ui_bases.ui_profile()["deviceSettings"])
    family = next(iter(profile["models"]))
    routed = profile["models"][family]["routedInterfaces"][0]
    routed["ospf"].update(enabled=True, area=[area])
    stored: Json = {**profile, "segments": held["segments"]}
    exported = cast("dict[str, Any]", named(DEVICE, stored, PROFILE))
    shown = exported["models"][family]["routed_interfaces"]
    assert shown[0]["ospf"]["area"] == area
    ctx = Context(PROFILE)
    reading = read_document(DEVICE, exported, stored, ctx=ctx)
    assert plan_edits(DEVICE, stored, reading, PROFILE) == ()
