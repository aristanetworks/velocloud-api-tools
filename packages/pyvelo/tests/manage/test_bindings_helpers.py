import pytest
from pyvelo.core.json import ABSENT, Json, Value
from pyvelo.manage.bindings.base import Read, Unrepresentable
from pyvelo.manage.bindings.helpers import (
    Difference,
    as_list,
    expect,
    first_difference,
    listed,
    override_change,
    read_each,
    read_keyed,
    rows_at,
    segment_name,
)
from pyvelo.manage.model.common import names_of
from pyvelo.manage.snapshot import listed_modules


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


def test_a_row_that_is_not_typical_is_held_without_showing_its_secrets() -> None:
    row = {"radius": {"server": "192.0.2.1", "secret": "s3cret"}}
    assert expect("port GE3", row, {"radius": None}) == Unrepresentable(
        'port GE3: radius is {"secret":"***","server":"192.0.2.1"}, not null'
    )


def test_a_secret_that_is_not_typical_is_told_by_its_name_alone() -> None:
    row: dict[str, Json] = {"md5Password": "s3cret", "keys": [{"psk": "s3cret-a"}]}
    assert expect("BGP", row, {"md5Password": ""}) == (
        Unrepresentable("BGP: md5Password differs (secret)")
    )
    assert expect("BGP", row, {"keys": [{"psk": "s3cret-b"}]}) == (
        Unrepresentable("BGP: keys differs (secret)")
    )


def test_what_an_overridden_secret_holds_is_not_shown() -> None:
    held = override_change("GE3", {"password": {"value": "s3cret"}}, {}, ())
    assert held is not None
    assert held.reason.startswith("GE3: password.value differs (secret); ")


def test_rows_that_are_no_list_are_told_without_their_secrets() -> None:
    assert listed("BGP", "neighbors", {"md5Password": "s3cret"}) == (
        Unrepresentable('BGP: neighbors is {"md5Password":"***"}, not a list')
    )


@pytest.mark.parametrize("nothing", [None, ABSENT])
def test_a_block_differs_from_none_by_its_first_setting(nothing: Value) -> None:
    block: Json = {"apn": "internet", "mode": 1}
    apn = ("cellular", "apn")
    assert first_difference(block, nothing, at=("cellular",)) == (
        Difference(apn, "internet", ABSENT)
    )
    assert first_difference(nothing, block, at=("cellular",)) == (
        Difference(apn, ABSENT, "internet")
    )
    assert first_difference({}, nothing, at=("cellular",)) == (
        Difference(("cellular",), {}, nothing)
    )


def test_a_segment_entry_without_a_name_is_told_by_its_keys_alone() -> None:
    with pytest.raises(TypeError) as refused:
        _ = segment_name({"snmp": {"community": "s3cret"}, "segment": {"id": 1}})
    assert str(refused.value) == (
        "a segment entry without a segment name, with the keys segment, snmp"
    )


@pytest.mark.parametrize(
    ("modules", "told"),
    [
        ({"WAN": {"password": "s3cret"}}, "expected a JSON array, got dict"),
        (["s3cret"], "expected a JSON object, got str"),
    ],
)
def test_modules_of_another_shape_are_told_by_their_type_alone(
    modules: Json, told: str
) -> None:
    with pytest.raises(TypeError) as refused:
        _ = listed_modules({"name": "spoke", "modules": modules})
    assert str(refused.value) == told
