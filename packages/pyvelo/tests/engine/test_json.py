from typing import cast

import pyvelo.core.base
import pyvelo.engine.json
from pyvelo.engine.json import ABSENT, Json, copy_json, same_json


def test_booleans_are_not_numbers() -> None:
    assert not same_json(True, 1)  # noqa: FBT003 (a boolean is the case)
    assert not same_json(0, False)  # noqa: FBT003 (a boolean is the case)
    assert same_json(1, 1.0)
    assert not same_json([True], [1])
    assert same_json({"a": [1, {"b": 2.0}]}, {"a": [1.0, {"b": 2}]})


def test_absent_is_only_absent() -> None:
    assert same_json(ABSENT, ABSENT)
    assert not same_json(ABSENT, None)
    assert not ABSENT
    assert repr(ABSENT) == "ABSENT"


def test_copy_json_shares_nothing() -> None:
    value: Json = {"a": [{"b": 1}]}
    copied = copy_json(value)
    assert copied == value
    assert copied is not value
    assert (
        cast("dict[str, list[dict[str, int]]]", copied)["a"][0]
        is not cast("dict[str, list[dict[str, int]]]", value)["a"][0]
    )


def test_copy_json_keeps_scalars_and_absent() -> None:
    assert copy_json(ABSENT) is ABSENT
    assert copy_json(None) is None
    assert copy_json("x") == "x"


def test_core_still_exports_same_json() -> None:
    assert pyvelo.core.base.same_json is pyvelo.engine.json.same_json
    assert pyvelo.core.base.is_list is pyvelo.engine.json.is_list
    assert pyvelo.core.base.is_dict is pyvelo.engine.json.is_dict
