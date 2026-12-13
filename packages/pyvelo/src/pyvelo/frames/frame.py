"""``Frame``: a table of VCO rows over a Polars ``DataFrame``."""

from __future__ import annotations

import uuid
from decimal import Decimal
from typing import TYPE_CHECKING, Any, ClassVar, Final, cast, override

import polars as pl
import pyarrow as pa
import pyarrow.parquet as pq
from pydantic_core import to_jsonable_python

from pyvelo.frames.meta import (
    IRREGULAR,
    PRUNED,
    Agg,
    ColumnMeta,
    Display,
    FrameMeta,
    Stat,
)

if TYPE_CHECKING:
    import os
    from collections.abc import Iterator

_META_KEY: Final = b"pyvelo"


class GroupByProxy:
    """The keys of a ``Frame.group_by``, waiting for ``agg``."""

    __slots__: ClassVar[tuple[str, ...]] = ("_df", "_keys", "_meta")

    def __init__(
        self, df: pl.DataFrame, keys: list[str], meta: FrameMeta | None = None
    ) -> None:
        """A grouping of *df* by the columns in *keys*, with the frame's *meta*."""
        self._df: pl.DataFrame = df
        self._keys: list[str] = keys
        self._meta: FrameMeta | None = meta

    def agg(
        self,
        *exprs: pl.Expr,
        count: str | None = None,
        sum_: str | list[str] | None = None,
        mean: str | list[str] | None = None,
        min_: str | list[str] | None = None,
        max_: str | list[str] | None = None,
    ) -> Frame:
        """Aggregate each group into one row of a new ``Frame``.

        *exprs* are Polars expressions, used as given. *count* names a column for
        the group's row count. *sum*, *mean*, *min* and *max* each name a column or
        columns, and give one result column per name, called ``<column>_<function>``.
        The result has metadata when the frame has: the keys keep theirs, each
        function result is a measure with the unit of its column, and an *exprs* result
        is an attribute.
        """
        agg_exprs: list[pl.Expr] = list(exprs)
        if count:
            agg_exprs.append(pl.len().alias(count))
        functions: list[tuple[str, str]] = []
        for label, func in [
            (sum_, "sum"),
            (mean, "mean"),
            (min_, "min"),
            (max_, "max"),
        ]:
            if label is None:
                continue
            cols = [label] if isinstance(label, str) else label
            agg_exprs.extend(
                getattr(pl.col(c), func)().alias(f"{c}_{func}") for c in cols
            )
            functions.extend((c, func) for c in cols)
        result = self._df.group_by(self._keys).agg(agg_exprs)
        if self._meta is None:
            return Frame.from_polars(result)
        derived: dict[str, ColumnMeta] = {}
        warnings: list[str] = []
        if count:
            derived[count] = ColumnMeta(
                name=count, role="measure", unit="count", stat="count", agg="sum"
            )
        for c, func in functions:
            source = self._meta.column(c)
            derived[f"{c}_{func}"] = _function_meta(source, func)
            if func == "sum" and source.defined_at is not None:
                at = ", ".join(source.defined_at)
                warnings.append(f"{c}_sum double-counts {c}, defined at {at}")
        return Frame.from_polars(
            result,
            _grouped_meta(self._meta, self._keys, result.columns, derived, warnings),
        )


_FUNCTION_AGG: Final[dict[str, Agg]] = {"min": "min", "max": "max", "mean": "none"}


def _function_meta(source: ColumnMeta, func: str) -> ColumnMeta:
    agg: Agg = (
        ("sum" if source.agg == "sum" and source.defined_at is None else "none")
        if func == "sum"
        else _FUNCTION_AGG[func]
    )
    return ColumnMeta(
        name=f"{source.name}_{func}",
        role="measure",
        unit=source.unit,
        stat=cast("Stat", func),
        agg=agg,
        metric=source.metric,
        facets=source.facets,
        display=None
        if source.display is None
        else Display(name=f"{source.display.name} · {func}"),
    )


def _grouped_meta(
    meta: FrameMeta,
    keys: list[str],
    result_columns: list[str],
    derived: dict[str, ColumnMeta],
    extra_warnings: list[str],
) -> FrameMeta:
    key_set = set(keys)
    by_name: dict[str, ColumnMeta] = {}
    for k in keys:
        column = meta.column(k)
        if column.defined_at is not None and not key_set.issuperset(column.defined_at):
            column = column.model_copy(update={"defined_at": None})
        by_name[k] = column
    by_name |= derived
    columns = [
        by_name.get(name) or ColumnMeta(name=name, role="attribute", agg="none")
        for name in result_columns
    ]
    kind = meta.kind
    bucket_s = meta.bucket_s
    warnings = [w for w in meta.warnings if w != PRUNED]
    if kind == "series" and "ts" not in key_set:
        kind, bucket_s = "totals", None
    elif kind == "events":
        if "ts" in key_set:
            kind = "series"
            warnings.append(IRREGULAR)
        else:
            kind = "totals"
    vantage = meta.vantage
    if (
        vantage is not None
        and vantage.column is not None
        and vantage.column not in key_set
    ):
        vantage = None
    warnings = [*warnings, *extra_warnings, f"grouped by {', '.join(keys)}", PRUNED]
    fields: dict[str, Any] = {n: getattr(meta, n) for n in FrameMeta.model_fields}
    return FrameMeta.model_validate(
        fields
        | {
            "kind": kind,
            "entity": "group",
            "grain": keys,
            "bucket_s": bucket_s,
            "vantage": vantage,
            "warnings": warnings,
            "others": None,
            "columns": columns,
        }
    )


def _check_meta_names(meta: FrameMeta | None, columns: list[str]) -> None:
    if meta is None:
        return
    names = [c.name for c in meta.columns]
    if names != columns:
        raise ValueError(f"meta describes columns {names}, but the table has {columns}")


class Frame:
    """VCO rows as a Polars ``DataFrame``, with operations that return new frames.

    Every ``FrameReader`` method returns one. ``to_polars`` gives the frame itself
    for anything the operations here do not cover.
    """

    __slots__: ClassVar[tuple[str, ...]] = ("_df", "_meta")

    def __init__(
        self,
        columns: list[str],
        rows: list[dict[str, Any]],
        *,
        meta: FrameMeta | None = None,
    ) -> None:
        """A frame of *rows*, each a dict read by the names in *columns*.

        A key a row lacks gives null, and a UUID gives its text. With no rows, every
        column is a string column. *meta* describes the columns.
        """
        _check_meta_names(meta, columns)
        self._meta: FrameMeta | None = meta
        if rows:
            data = {c: [_uuid_text(row.get(c)) for row in rows] for c in columns}
            self._df: pl.DataFrame = pl.DataFrame(data)
        else:
            self._df = pl.DataFrame(schema=dict.fromkeys(columns, pl.Utf8))

    @classmethod
    def from_polars(cls, df: pl.DataFrame, meta: FrameMeta | None = None) -> Frame:
        """A ``Frame`` over *df*, as it is, described by *meta*."""
        _check_meta_names(meta, df.columns)
        frame = object.__new__(cls)
        frame._df = df
        frame._meta = meta
        return frame

    @property
    def meta(self) -> FrameMeta | None:
        """The frame's metadata; ``None`` for a frame no method declared."""
        return self._meta

    # -- backward-compat properties -------------------------------------------

    @property
    def columns(self) -> list[str]:
        """The column names, in order."""
        return self._df.columns

    @property
    def rows(self) -> list[dict[str, Any]]:
        """Every row as a dict, column name to value."""
        return self._df.to_dicts()

    def _pruned(self, names: list[str]) -> FrameMeta | None:
        return None if self._meta is None else self._meta.pruned(names)

    # -- core operations (return new Frame) -----------------------------

    def filter(self, field: str, operator: str, value: Any) -> Frame:
        """The rows where column *field* matches *value* by *operator*.

        *operator* is a comparison (``==``, ``!=``, ``>``, ``>=``, ``<``, ``<=``),
        ``in`` or ``not_in`` a list, ``contains``, ``starts_with`` or ``ends_with`` on
        the value as text, or ``is_null`` or ``is_not_null`` (*value* unused). Any
        other raises ``ValueError``.
        """
        ops: dict[str, Any] = {
            "==": lambda c, v: c == v,
            "!=": lambda c, v: c != v,
            ">": lambda c, v: c > v,
            ">=": lambda c, v: c >= v,
            "<": lambda c, v: c < v,
            "<=": lambda c, v: c <= v,
            "in": lambda c, v: c.is_in(v),
            "not_in": lambda c, v: ~c.is_in(v),
            "contains": lambda c, v: c.cast(pl.Utf8).str.contains(v, literal=True),
            "starts_with": lambda c, v: c.cast(pl.Utf8).str.starts_with(v),
            "ends_with": lambda c, v: c.cast(pl.Utf8).str.ends_with(v),
            "is_null": lambda c, _: c.is_null(),
            "is_not_null": lambda c, _: c.is_not_null(),
        }
        builder = ops.get(operator)
        if builder is None:
            raise ValueError(
                f"Unknown operator {operator!r}. Supported: {', '.join(sorted(ops))}"
            )
        expr = builder(pl.col(field), value)
        return Frame.from_polars(self._df.filter(expr), self._meta)

    def group_by(self, fields: str | list[str]) -> GroupByProxy:
        """A grouping by the column or columns *fields*; ``agg`` makes the frame."""
        keys = [fields] if isinstance(fields, str) else list(fields)
        return GroupByProxy(self._df, keys, self._meta)

    def top_n(
        self,
        n: int,
        *,
        by: str,
        descending: bool = True,
    ) -> Frame:
        """The first *n* rows by column *by*, largest first when *descending*."""
        sorted_df = self._df.sort(by, descending=descending)
        return Frame.from_polars(sorted_df.head(n), self._meta)

    def sort(self, field: str, *, descending: bool = False) -> Frame:
        """The rows sorted by column *field*."""
        return Frame.from_polars(
            self._df.sort(field, descending=descending), self._meta
        )

    def select(self, columns: list[str]) -> Frame:
        """Only *columns*, in that order."""
        df = self._df.select(columns)
        return Frame.from_polars(df, self._pruned(df.columns))

    def drop(self, columns: list[str]) -> Frame:
        """Every column but *columns*."""
        df = self._df.drop(columns)
        return Frame.from_polars(df, self._pruned(df.columns))

    def head(self, n: int = 5) -> Frame:
        """The first *n* rows."""
        return Frame.from_polars(self._df.head(n), self._meta)

    def tail(self, n: int = 5) -> Frame:
        """The last *n* rows."""
        return Frame.from_polars(self._df.tail(n), self._meta)

    # -- export ---------------------------------------------------------------

    def to_polars(self) -> pl.DataFrame:
        """The Polars ``DataFrame`` the frame holds, not a copy."""
        return self._df

    def to_dataframe(self) -> pl.DataFrame:
        """The Polars ``DataFrame`` the frame holds; the same as ``to_polars``."""
        return self._df

    def to_arrow(self) -> pa.Table:  # pyright: ignore[reportUnknownParameterType]  # pyarrow ships no stubs
        """The frame as an Arrow table, with ``meta`` as JSON in the schema metadata.

        Raises ``TypeError`` for a column of Python objects, which Arrow cannot hold.
        """
        objects = [n for n, dtype in self._df.schema.items() if dtype == pl.Object]
        if objects:
            msg = (
                f"columns {objects} hold Python objects, which Arrow cannot hold: "
                "convert them to a Polars type first"
            )
            raise TypeError(msg)
        table = self._df.to_arrow()
        if self._meta is None:
            return table
        meta = self._meta.model_dump_json().encode()
        return table.replace_schema_metadata(
            (table.schema.metadata or {}) | {_META_KEY: meta}
        )

    @classmethod
    def from_arrow(cls, table: pa.Table) -> Frame:  # pyright: ignore[reportUnknownParameterType]  # pyarrow ships no stubs
        """A frame from an Arrow table; its ``meta`` comes from the schema metadata."""
        df = cast("pl.DataFrame", pl.from_arrow(table))
        raw = (table.schema.metadata or {}).get(_META_KEY)
        if raw is None:
            return cls.from_polars(df)
        return cls.from_polars(df, FrameMeta.model_validate_json(raw))

    def write_parquet(self, path: str | os.PathLike[str]) -> None:
        """Write the frame, with its ``meta``, to a Parquet file at *path*."""
        pq.write_table(self.to_arrow(), path)

    @classmethod
    def read_parquet(cls, path: str | os.PathLike[str]) -> Frame:
        """The frame in the Parquet file at *path*, with its ``meta``."""
        return cls.from_arrow(pq.read_table(path))

    def to_dict(
        self,
        *,
        max_rows: int = 50,
        include_schema: bool = True,
        include_display: bool = False,
    ) -> dict[str, Any]:
        """The frame as a JSON-ready dict: ``total_rows``, ``columns`` and ``rows``.

        At most *max_rows* rows are given; when there are more, ``truncated`` and
        ``showing`` say so. With *include_schema*, ``schema`` maps each column to its
        Polars type. With *include_display*, ``meta`` keeps each column's
        ``display``.

        Temporal values use ISO 8601, UUIDs and finite decimals use text,
        binary values use URL-safe base64, and non-finite floats and decimals
        become null. These conversions also apply inside lists and dicts.
        Object values require a supported JSON representation.
        """
        total = len(self._df)
        truncated = total > max_rows
        df = self._df.head(max_rows) if truncated else self._df
        rows = df.to_dicts()
        object_columns = [
            name for name, dtype in df.schema.items() if dtype == pl.Object
        ]
        # Polars Decimal values are finite. Object columns can hold Python
        # Decimals that the JSON serializer would otherwise turn into text.
        for column in object_columns:
            for row in rows:
                row[column] = _null_nonfinite_decimals(row[column])
        result: dict[str, Any] = {
            "total_rows": total,
            "columns": self._df.columns,
            "rows": to_jsonable_python(rows, inf_nan_mode="null", bytes_mode="base64"),
        }
        if truncated:
            result["truncated"] = True
            result["showing"] = max_rows
        if self._meta is not None:
            exclude = None if include_display else {"columns": {"__all__": {"display"}}}
            result["meta"] = self._meta.model_dump(mode="json", exclude=exclude)
        if include_schema:
            result["schema"] = {
                name: str(dtype)
                for name, dtype in zip(self._df.columns, self._df.dtypes, strict=True)
            }
        return result

    # -- dunder ---------------------------------------------------------------

    def __iter__(self) -> Iterator[dict[str, Any]]:
        """Each row as a dict."""
        return iter(self._df.to_dicts())

    def __len__(self) -> int:
        """The number of rows."""
        return len(self._df)

    @override
    def __repr__(self) -> str:
        return f"Frame(columns={self._df.columns}, rows={len(self._df)})"


def _uuid_text(value: Any) -> Any:
    return str(value) if isinstance(value, uuid.UUID) else value


def _null_nonfinite_decimals(value: Any) -> Any:
    if isinstance(value, Decimal) and not value.is_finite():
        return None
    if isinstance(value, dict):
        return {key: _null_nonfinite_decimals(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_null_nonfinite_decimals(item) for item in value]
    return value
