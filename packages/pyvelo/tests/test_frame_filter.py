import math
from datetime import UTC, datetime, timedelta, timezone
from typing import TYPE_CHECKING, Final, Literal

import polars as pl
import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import BaseModel, ValidationError
from pyvelo.client import FilterError
from pyvelo.client.filters.spec import (
    Bool,
    Date,
    Field,
    FilterSpec,
    Number,
    Text,
    client,
    default_ops,
)
from pyvelo.client.filters.translate import split
from pyvelo.client.filters.wire import EDGES_WIRE
from pyvelo.core import F
from pyvelo.core.filters import LIST_OPS, NULL_OPS, All, Any_, Condition, Filter, Scalar
from pyvelo.frames.frame import Frame

if TYPE_CHECKING:
    from _typeshed import SupportsRichComparison

T0: Final = datetime(2026, 1, 1, tzinfo=UTC)
SCHEMA: Final = {
    "id": pl.Int64,
    "name": pl.String,
    "n": pl.Int64,
    "x": pl.Float64,
    "up": pl.Boolean,
    "seen": pl.Datetime("us", "UTC"),
    "tags": pl.List(pl.String),
}
ROWS: Final = [
    (1, "Alpha", 1, 0.5, True, T0, ["a"]),
    (2, "beta", 2, math.nan, False, T0 + timedelta(hours=1), None),
    (3, None, None, None, None, None, None),
    (4, "GAMMA", 3, 2.5, True, T0 + timedelta(hours=2), []),
]


def _frame() -> Frame:
    return Frame.from_polars(pl.DataFrame(ROWS, schema=SCHEMA, orient="row"))


def _ids(filter_: Filter | dict[str, object]) -> list[int]:
    return [row["id"] for row in _frame().filter(filter_)]


@pytest.mark.parametrize(
    ("filter_", "ids"),
    [
        pytest.param(F.n == 2, [2], id="op-eq"),
        pytest.param(F.n != 2, [1, 4], id="op-ne"),
        pytest.param(F.n > 1, [2, 4], id="op-gt"),
        pytest.param(F.n >= 2, [2, 4], id="op-ge"),
        pytest.param(F.n < 2, [1], id="op-lt"),
        pytest.param(F.n <= 2, [1, 2], id="op-le"),
        pytest.param(F.n.between(2, 3), [2, 4], id="op-between"),
        pytest.param(F.n > 1.5, [2, 4], id="op-gt-float-bound"),
        pytest.param(F.name.in_(["Alpha", "beta"]), [1, 2], id="op-in"),
        pytest.param(F.name.not_in(["Alpha"]), [2, 4], id="op-not_in"),
        pytest.param(F.name.contains("LP"), [1], id="op-contains"),
        pytest.param(F.name.not_contains("LP"), [2, 4], id="op-not_contains"),
        pytest.param(F.name.starts_with("g"), [4], id="op-starts_with"),
        pytest.param(F.name.not_starts_with("g"), [1, 2], id="op-not_starts_with"),
        pytest.param(F.name.ends_with("TA"), [2], id="op-ends_with"),
        pytest.param(F.name.not_ends_with("TA"), [1, 4], id="op-not_ends_with"),
        pytest.param(F.name.is_null(), [3], id="op-is_null"),
        pytest.param(F.name.is_not_null(), [1, 2, 4], id="op-is_not_null"),
        pytest.param(F.up == True, [1, 4], id="op-bool-eq"),  # noqa: E712
        pytest.param(
            F.seen >= "2026-01-01T02:00:00+01:00", [2, 4], id="op-date-ge-offset"
        ),
        pytest.param(
            F.seen.between("2025-12-31T19:00:00-05:00", "2026-01-01T01:00:00Z"),
            [1, 2],
            id="op-date-between-offsets",
        ),
        pytest.param(F.tags.is_null(), [2, 3], id="op-list-is_null"),
        pytest.param((F.n == 1) | F.name.is_null(), [1, 3], id="combine-or"),
        pytest.param(
            (F.n > 1) & (F.up == True),  # noqa: E712
            [4],
            id="combine-and",
        ),
        pytest.param(
            {"any": [{"field": "n", "op": "==", "value": 3}, F.n < 2]},
            [1, 4],
            id="combine-data-form",
        ),
        pytest.param(F.name != "beta", [1, 4], id="null-ne"),
        pytest.param(F.name.not_in(["zz"]), [1, 2, 4], id="null-not_in"),
        pytest.param(F.name.not_contains("zz"), [1, 2, 4], id="null-not_contains"),
        pytest.param(
            F.name.not_starts_with("zz"), [1, 2, 4], id="null-not_starts_with"
        ),
        pytest.param(F.name.not_ends_with("zz"), [1, 2, 4], id="null-not_ends_with"),
        pytest.param(F.name == "alpha", [], id="case-eq-exact"),
        pytest.param(F.name != "ALPHA", [1, 2, 4], id="case-ne-exact"),
        pytest.param(F.name.in_(["ALPHA", "Beta"]), [], id="case-in-exact"),
        pytest.param(F.name.contains("lPh"), [1], id="case-contains-ignores-case"),
        pytest.param(
            F.name.starts_with("ALP"), [1], id="case-starts_with-ignores-case"
        ),
        pytest.param(F.name.ends_with("mma"), [4], id="case-ends_with-ignores-case"),
        pytest.param(F.x > 0, [1, 4], id="nan-gt-zero"),
        pytest.param(F.x != 0.5, [2, 4], id="nan-ne-value"),
        pytest.param(F.x.not_in([0.5]), [2, 4], id="nan-not_in"),
        pytest.param(Condition(field="x", op="==", value=math.nan), [], id="nan-eq"),
        pytest.param(Condition(field="x", op="<", value=math.nan), [], id="nan-lt"),
        pytest.param(
            Condition(field="x", op="!=", value=math.nan), [1, 2, 4], id="nan-ne"
        ),
    ],
)
def test_keeps_the_rows(filter_: Filter | dict[str, object], ids: list[int]) -> None:
    assert _ids(filter_) == ids


@pytest.mark.parametrize(
    ("filter_", "kept"),
    [
        (F.t < "2026-01-01T00:00:00.0005Z", 1),
        (F.t == "2026-01-01T00:00:00.0005Z", 0),
        (F.t >= "2026-01-01T00:00:00.0005Z", 0),
    ],
)
@pytest.mark.parametrize("unit", ["ms", "us", "ns"])
def test_a_time_column_compares_at_the_value_precision(
    filter_: Filter, kept: int, unit: Literal["ms", "us", "ns"]
) -> None:
    df = pl.DataFrame({"t": [T0]}, schema={"t": pl.Datetime(unit, "UTC")})
    assert len(Frame.from_polars(df).filter(filter_)) == kept


@pytest.mark.parametrize(
    ("filter_", "kept"),
    [
        (F.i == float(2**53), [2**53]),
        (F.i > float(2**53), [2**53 + 1, 2**63 - 1]),
        (F.i.in_([float(2**53 + 2)]), []),
        (F.i < float(2**63), [2**53, 2**53 + 1, 2**63 - 1]),
        (F.i == float(2**63), []),
        (F.i < 1e30, [2**53, 2**53 + 1, 2**63 - 1]),
    ],
)
def test_an_integral_float_compares_exactly_with_integers(
    filter_: Filter, kept: list[int]
) -> None:
    frame = Frame(
        columns=["i"], rows=[{"i": 2**53}, {"i": 2**53 + 1}, {"i": 2**63 - 1}]
    )
    assert [row["i"] for row in frame.filter(filter_)] == kept


def test_an_all_null_column_passes_only_is_null() -> None:
    frame = Frame(columns=["a", "b"], rows=[{"a": 1, "b": None}])
    assert len(frame.filter(F.b == 3)) == 0
    assert len(frame.filter(F.b != 3)) == 0
    assert len(frame.filter(F.b.contains("x"))) == 0
    assert len(frame.filter(F.b.is_null())) == 1


def test_an_empty_frame_refuses_by_its_column_types() -> None:
    typed = Frame.from_polars(pl.DataFrame(schema=SCHEMA))
    with pytest.raises(FilterError, match="takes a number, got '1'"):
        _ = typed.filter(F.n == "1")
    untyped = Frame(columns=["n"], rows=[])
    assert untyped.to_polars().schema["n"] == pl.Null
    assert len(untyped.filter(F.n > 5)) == 0
    with pytest.raises(FilterError, match="not a column"):
        _ = untyped.filter(F.b == 1)


@pytest.mark.parametrize(
    ("filter_", "message"),
    [
        (F.nope == 1, "'nope' is not a column of the frame.*Columns: 'id', 'name'"),
        (F.n.contains("1"), "'n' does not take 'contains': the column holds Int64"),
        (F.seen.starts_with("2026"), "'seen' does not take 'starts_with'"),
        (F.up.ends_with("t"), "'up' does not take 'ends_with'"),
        (F.n == "1", "takes a number, got '1'"),
        (F.n == True, "takes a number, got True"),  # noqa: E712
        (F.x.in_([1, "2"]), "takes a number, got '2'"),
        (F.name == 1, "takes a string, got 1"),
        (F.name.contains(1), "takes a string, got 1"),
        (F.up == 1, "takes true or false, got 1"),
        (F.seen > "2026-01-01T00:00:00", "takes an ISO 8601 time with an offset"),
        (F.seen == 5, "takes an ISO 8601 time with an offset"),
        (F.tags == "a", "'tags' holds List\\(String\\), which the filter cannot"),
    ],
)
def test_refusals(filter_: Filter, message: str) -> None:
    with pytest.raises(FilterError, match=message):
        _ = _frame().filter(filter_)


@pytest.mark.parametrize(
    "filter_",
    [
        F.name > "B",
        F.name >= "B",
        F.name < "B",
        F.name <= "B",
        F.name.between("A", "B"),
        F.up > False,
        F.up >= False,
        F.up < True,
        F.up <= True,
        F.up.between(False, True),  # noqa: FBT003
    ],
)
def test_text_and_bool_columns_refuse_ordering(filter_: Condition) -> None:
    with pytest.raises(FilterError, match=f"does not take '{filter_.op}'.*Allowed:"):
        _ = _frame().filter(filter_)


def test_a_naive_time_column_is_refused() -> None:
    frame = Frame(columns=["t"], rows=[{"t": datetime(2026, 1, 1)}])  # noqa: DTZ001
    with pytest.raises(FilterError, match="cannot compare as a read does"):
        _ = frame.filter(F.t > "2026-01-01T00:00:00Z")


def test_a_malformed_data_form_is_refused() -> None:
    with pytest.raises(ValidationError):
        _ = _frame().filter({"field": "n", "op": "~", "value": 1})


class _Row(BaseModel):
    name: str | None
    n: int | None
    x: float | None
    up: bool | None
    seen: datetime | None


_SPEC: Final = FilterSpec(
    fields=(
        Field("name", Text, client("name")),
        Field("n", Number, client("n")),
        Field("x", Number, client("x")),
        Field("up", Bool, client("up")),
        Field("seen", Date, client("seen")),
    ),
    wire=EDGES_WIRE,
    item_type=_Row,
)
_TIMES: Final = st.sampled_from([T0 + timedelta(minutes=30 * k) for k in range(4)])
_NUMBERS: Final = st.integers(-3, 3) | st.floats(-3, 3) | st.just(math.inf)
_VALUES: Final[dict[str, st.SearchStrategy[Scalar | datetime]]] = {
    "name": st.text(alphabet="aAbBéÉ", max_size=3),
    "n": _NUMBERS,
    "x": _NUMBERS,
    "up": st.booleans(),
    "seen": _TIMES,
}
_CELLS: Final[dict[str, st.SearchStrategy[Scalar | datetime]]] = {
    "name": _VALUES["name"],
    "n": st.integers(-3, 3),
    "x": st.floats(-3, 3) | st.sampled_from([math.nan, math.inf, -math.inf]),
    "up": st.booleans(),
    "seen": _TIMES,
}


def _pair[T: SupportsRichComparison](
    values: st.SearchStrategy[T],
) -> st.SearchStrategy[list[T]]:
    return st.lists(values, min_size=2, max_size=2).map(sorted)


_PAIRS: Final = {field: _pair(values) for field, values in _VALUES.items()}
_OFFSETS: Final = st.integers(-12, 12).map(lambda h: timezone(timedelta(hours=h)))


def _wire(value: Scalar | datetime, offset: timezone) -> Scalar:
    return (
        value.astimezone(offset).isoformat() if isinstance(value, datetime) else value
    )


@st.composite
def _value(draw: st.DrawFn, field: str) -> Scalar:
    return _wire(draw(_VALUES[field]), draw(_OFFSETS))


@st.composite
def _conditions(draw: st.DrawFn) -> Condition:
    field = draw(st.sampled_from(list(_VALUES)))
    op = draw(st.sampled_from(default_ops(_SPEC.field(field).type)))
    if op in NULL_OPS:
        return Condition(field=field, op=op)
    if op in LIST_OPS:
        return Condition(
            field=field,
            op=op,
            value=draw(st.lists(_value(field), min_size=1, max_size=3)),
        )
    if op == "between":
        ends = draw(_PAIRS[field])
        offset = draw(_OFFSETS)
        return Condition(field=field, op=op, value=[_wire(end, offset) for end in ends])
    return Condition(field=field, op=op, value=draw(_value(field)))


_FILTERS: Final = st.recursive(
    _conditions(),
    lambda children: (
        st.lists(children, min_size=1, max_size=3).map(lambda items: All(all=items))
        | st.lists(children, min_size=1, max_size=3).map(lambda items: Any_(any=items))
    ),
    max_leaves=6,
)
_ROWS: Final = st.lists(
    st.fixed_dictionaries({k: st.none() | cells for k, cells in _CELLS.items()}),
    max_size=6,
)


@given(filter_=_FILTERS, rows=_ROWS)
def test_a_frame_keeps_the_rows_a_read_keeps(
    filter_: Filter, rows: list[dict[str, object]]
) -> None:
    predicate = split(filter_, _SPEC, None).client
    assert predicate is not None
    read = [i for i, row in enumerate(rows) if predicate(_Row.model_validate(row))]
    df = pl.DataFrame(
        [{"i": i, **row} for i, row in enumerate(rows)],
        schema={"i": pl.Int64} | {k: SCHEMA[k] for k in _CELLS},
    )
    kept = Frame.from_polars(df).filter(filter_).to_polars()["i"].to_list()
    assert kept == read
