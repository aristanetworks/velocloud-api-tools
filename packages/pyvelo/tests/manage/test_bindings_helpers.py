from pyvelo.manage.bindings.base import Read, Unrepresentable
from pyvelo.manage.bindings.helpers import as_list, read_each, read_keyed, rows_at
from pyvelo.manage.model.common import names_of


def test_rows_at_keeps_the_object_rows_of_the_array_at_a_path() -> None:
    assert rows_at({"lan": {"networks": [{"a": 1}, 2, None]}}, "lan", "networks") == [
        {"a": 1}
    ]
    assert rows_at({"lan": None}, "lan", "networks") == []
    assert rows_at({"lan": {"networks": {}}}, "lan", "networks") == []
    assert rows_at([{"a": 1}]) == [{"a": 1}]


def test_as_list_reads_anything_else_as_empty() -> None:
    assert as_list([1]) == [1]
    assert as_list(None) == []
    assert as_list({"a": 1}) == []


def test_names_of_lists_the_names_or_says_none() -> None:
    assert names_of(["a", "b"]) == "a, b"
    assert names_of(iter(())) == "(none)"


def test_read_keyed_holds_the_first_unreadable_row_and_a_repeated_key() -> None:
    def read(row: int) -> Read[tuple[str, int]]:
        return Unrepresentable(f"row {row}") if row < 0 else (str(row % 2), row)

    def twice(key: str) -> str:
        return f"{key}: listed twice"

    assert read_keyed([1, 2], read, twice) == {"1": 1, "0": 2}
    assert read_keyed([1, -1, 3], read, twice) == Unrepresentable("row -1")
    assert read_keyed([1, 3], read, twice) == Unrepresentable("1: listed twice")


def test_read_each_reads_any_iterable_in_order() -> None:
    assert read_each(iter([1, 2]), lambda row: row * 2) == (2, 4)
