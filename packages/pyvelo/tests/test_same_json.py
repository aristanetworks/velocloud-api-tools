import pytest
from pydantic import MISSING
from pyvelo.core.json import same_json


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
