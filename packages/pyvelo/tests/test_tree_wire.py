import pytest
from pydantic import ValidationError
from pyvelo.client import FilterError
from pyvelo.client.filters.wire import (
    EDGES_WIRE,
    EVENTS_WIRE,
    LINK_INSIGHTS_WIRE,
    TreeWire,
)
from pyvelo.core.envelopes import ApiTreeFilter
from pyvelo.core.filters import Condition, F


def test_edges_wire_encodes_a_null_test_without_a_value() -> None:
    tree = EDGES_WIRE.encode(F.serial_number.is_null())
    assert tree.model_dump(by_alias=True, exclude_unset=True) == {
        "field": "serial_number",
        "operator": "isNull",
    }


def test_edges_wire_encodes_a_not_null_test_without_a_value() -> None:
    tree = EDGES_WIRE.encode(F.serial_number.is_not_null())
    assert tree.model_dump(by_alias=True) == {
        "field": "serial_number",
        "operator": "isNotNull",
    }


def test_link_insights_wire_still_refuses_a_null_test() -> None:
    with pytest.raises(FilterError, match="no operator for 'is_null'"):
        _ = LINK_INSIGHTS_WIRE.encode(F.isp.is_null())


@pytest.mark.parametrize("value", ["branch_01", "50%", "a\\b"])
@pytest.mark.parametrize(
    "op",
    [
        "contains",
        "not_contains",
        "starts_with",
        "not_starts_with",
        "ends_with",
        "not_ends_with",
    ],
)
def test_edges_wire_does_not_carry_a_like_wildcard(op: str, value: str) -> None:
    condition = Condition(field="name", op=op, value=value)  # pyright: ignore[reportArgumentType]
    assert not EDGES_WIRE.carries(condition)
    with pytest.raises(FilterError, match="LIKE"):
        _ = EDGES_WIRE.encode(condition)


def test_edges_wire_carries_a_wildcard_in_an_exact_match() -> None:
    assert EDGES_WIRE.carries(F.name == "branch_01")


def test_edges_wire_carries_a_plain_text_match() -> None:
    assert EDGES_WIRE.carries(F.name.contains("branch"))


def test_edges_wire_encodes_the_edge_text_operators() -> None:
    tree = EDGES_WIRE.encode(F.name.not_starts_with("lab"))
    assert tree.model_dump(by_alias=True) == {
        "field": "name",
        "operator": "notStartsWith",
        "value": "lab",
    }


def test_edges_wire_has_no_strict_comparisons() -> None:
    assert not EDGES_WIRE.carries(F.count > 3)
    assert not EDGES_WIRE.carries(F.count < 3)


def test_link_insights_wire_does_not_refuse_a_wildcard() -> None:
    assert LINK_INSIGHTS_WIRE.carries(F.isp.contains("50%"))


def test_tree_leaf_refuses_a_value_on_a_null_test() -> None:
    with pytest.raises(ValidationError):
        _ = ApiTreeFilter(field="name", operator="isNull", value="x")


def test_tree_leaf_refuses_a_missing_value() -> None:
    with pytest.raises(ValidationError):
        _ = ApiTreeFilter(field="name", operator="is")


def test_null_op_mapped_to_value_operator_is_refused_at_declaration() -> None:
    with pytest.raises(FilterError):
        _ = TreeWire({"is_null": "is"})


def test_value_op_mapped_to_null_operator_is_refused_at_declaration() -> None:
    with pytest.raises(FilterError):
        _ = TreeWire({"==": "isNull"})


def test_events_wire_wraps_a_leaf_in_an_and_root() -> None:
    tree = EVENTS_WIRE.encode(F.severity == "WARNING")
    assert tree.model_dump(by_alias=True, exclude_unset=True) == {
        "and": [{"field": "severity", "operator": "is", "value": "WARNING"}]
    }


def test_events_wire_wraps_an_or_root() -> None:
    tree = EVENTS_WIRE.encode((F.severity == "WARNING") | (F.event == "EDGE_DOWN"))
    dumped = tree.model_dump(by_alias=True, exclude_unset=True)
    assert list(dumped) == ["and"]
    assert list(dumped["and"][0]) == ["or"]


def test_events_wire_keeps_an_and_root_as_is() -> None:
    tree = EVENTS_WIRE.encode((F.severity == "WARNING") & (F.event == "EDGE_DOWN"))
    assert len(tree.model_dump(by_alias=True, exclude_unset=True)["and"]) == 2


def test_and_root_counts_toward_the_depth_limit() -> None:
    wire = TreeWire({"==": "is"}, max_depth=1, and_root=True)
    assert not wire.carries(F.a == "x")


def test_edges_wire_still_sends_a_bare_leaf() -> None:
    tree = EDGES_WIRE.encode(F.edge_name == "a")
    assert "field" in tree.model_dump(by_alias=True, exclude_unset=True)
