from __future__ import annotations

from dataclasses import dataclass

from pydantic import MISSING
from pyvelo.analytics._helpers import cells, field


@dataclass
class _Row:
    name: object


def test_field_reads_a_set_value() -> None:
    assert field(_Row("a"), "name") == "a"


def test_field_is_null_for_an_unset_model_or_value() -> None:
    assert field(None, "name") is None
    assert field(MISSING, "name") is None
    assert field(_Row(MISSING), "name") is None


def test_field_is_null_for_an_absent_attribute() -> None:
    assert field(_Row("a"), "other") is None


def test_cells_name_each_column() -> None:
    assert cells(_Row("a"), {"row_name": "name", "gone": "other"}) == {
        "row_name": "a",
        "gone": None,
    }
