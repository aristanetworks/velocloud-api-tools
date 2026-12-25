import pytest
from pydantic import MISSING
from pyvelo.core.json import same_json
from pyvelo.core.path import Path
from pyvelo.core.rebase import raw_changes, rebase
from pyvelo.core.response_check import PlannedChange, check_response


@pytest.mark.parametrize(
    ("a", "b", "same"),
    [
        (0, False, False),
        (1, True, False),
        (1.0, True, False),
        (False, False, True),
        (1, 1.0, True),
        (0, -0.0, True),
        (1, 1.5, False),
        ("1", 1, False),
        (None, False, False),
        (None, 0, False),
        ([1, {"y": True}], [1.0, {"y": True}], True),
        ([1, {"y": True}], [1, {"y": 1}], False),
        ({"a": 1}, {"a": 1, "b": None}, False),
        ([1], [1, 1], False),
        (MISSING, MISSING, True),
        (MISSING, None, False),
    ],
)
def test_same_json(a: object, b: object, same: bool) -> None:  # noqa: FBT001 (a table of cases)
    assert same_json(a, b) is same
    assert same_json(b, a) is same


def test_an_object_is_the_same_as_itself() -> None:
    nan = float("nan")
    box = [nan]
    assert same_json(nan, nan)
    assert same_json(box, box)
    assert same_json({"x": box}, {"x": box})
    held = {"x": nan}
    assert same_json(held, held)
    assert not same_json([float("nan")], [float("nan")])


def test_a_boolean_in_place_of_a_number_is_a_change() -> None:
    (change,) = raw_changes({"x": [1, {"y": 0}]}, {"x": [1, {"y": False}]})
    assert str(change.path) == "x"
    assert change.after == [1, {"y": False}]
    out = rebase({"x": 0, "u": 1}, {"x": 0}, {"x": False})
    assert out == {"x": False, "u": 1}
    assert isinstance(out, dict)
    assert out["x"] is False


def test_a_whole_float_in_place_of_its_int_is_no_change() -> None:
    assert raw_changes({"x": 1}, {"x": 1.0}) == []
    out = rebase({"x": 1, "u": 1}, {"x": 1}, {"x": 1.0})
    assert isinstance(out, dict)
    assert type(out["x"]) is int


def test_the_response_check_holds_the_vco_to_the_type() -> None:
    kept = check_response({"x": 0}, {"x": False}, {"x": 0})
    assert [str(c.path) for c in kept.not_applied] == ["x"]
    as_number = check_response({"x": 2}, {"x": True}, {"x": 1})
    assert [str(c.path) for c in as_number.not_applied] == ["x"]
    whole = check_response({"x": 2}, {"x": 1.0}, {"x": 1})
    assert ([str(c.path) for c in whole.applied], whole.not_applied) == (["x"], ())
    beside = check_response({"x": 0}, {"x": 0}, {"x": False})
    assert [(str(c.path), c.stored) for c in beside.server_changes] == [("x", False)]
    assert PlannedChange(Path(("x",)), 0, 1, stored=False).clash is True
