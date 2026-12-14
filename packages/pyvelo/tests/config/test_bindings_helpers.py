from pyvelo.config.bindings.helpers import as_list, rows_at
from pyvelo.config.model.common import names_of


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
