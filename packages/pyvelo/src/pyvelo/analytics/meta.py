"""Frame and column metadata models (format ``pyvelo.frame/1``)."""

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, Final, Literal, Self

from pydantic import (
    AwareDatetime,
    BaseModel,
    JsonValue,
    SerializerFunctionWrapHandler,
    field_validator,
    model_serializer,
    model_validator,
)
from pydantic_core import to_jsonable_python

FRAME_FORMAT: Final = "pyvelo.frame/1"

type Kind = Literal["series", "totals", "events", "snapshot"]
type Role = Literal["id", "label", "time", "dimension", "measure", "attribute"]
type Unit = Literal[
    "ms", "s", "min", "pct", "bytes", "bps", "kbps", "packets", "count", "score", "dbm"
]
type Stat = Literal["sum", "mean", "max", "min", "p95", "count", "last"]
type Agg = Literal["sum", "mean", "max", "min", "last", "none"]
type Direction = Literal["rx", "tx"]
type Stage = Literal["before", "after"]
type Severity = Literal["fair", "critical", "total"]
type VantageEntity = Literal["edge", "gateway", "enterprise"]

_NO_SUM_UNITS: Final = frozenset({"ms", "pct", "bps", "kbps", "score", "dbm"})
PRUNED: Final = "pruned"
IRREGULAR: Final = "irregular"


class Facets(BaseModel, frozen=True):
    """Which value of a measure along each facet axis a column holds."""

    direction: Direction | None = None
    stage: Stage | None = None
    severity: Severity | None = None

    @model_serializer(mode="wrap")
    def _drop_none(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        dumped: dict[str, Any] = handler(self)
        return {k: v for k, v in dumped.items() if v is not None}


class ColumnMeta(BaseModel, frozen=True):
    """What one frame column holds and how it may be rolled up."""

    name: str
    role: Role
    unit: Unit | None = None
    stat: Stat | None = None
    agg: Agg = "none"
    weight_by: str | None = None
    metric: str | None = None
    facets: Facets = Facets()
    defined_at: list[str] | None = None
    description: str | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        if self.agg == "sum" and self.unit in _NO_SUM_UNITS:
            raise ValueError(f"{self.name}: a {self.unit} column cannot sum")
        if self.stat == "p95" and self.agg != "none":
            raise ValueError(f"{self.name}: a p95 column cannot be rolled up")
        if self.role == "measure" and self.metric is None:
            object.__setattr__(self, "metric", self.name)
        return self


class Vantage(BaseModel, frozen=True):
    """The entity a frame's directed measures are seen from."""

    entity: VantageEntity
    id: int | None = None
    name: str | None = None
    column: str | None = None

    @model_validator(mode="after")
    def _one_of_id_and_column(self) -> Self:
        if (self.id is None) == (self.column is None):
            raise ValueError("a vantage sets exactly one of id and column")
        return self


class Source(BaseModel, frozen=True):
    """The method and the JSON-able arguments a frame came from."""

    method: str
    params: dict[str, JsonValue]


class FrameMeta(BaseModel, frozen=True):
    """Self-description of a metric frame."""

    format: Literal["pyvelo.frame/1"] = FRAME_FORMAT
    kind: Kind
    entity: str
    grain: list[str]
    enterprise_id: int | None = None
    interval_start: AwareDatetime | None = None
    interval_end: AwareDatetime | None = None
    bucket_s: int | None = None
    as_of: AwareDatetime | None = None
    source: Source
    vantage: Vantage | None = None
    warnings: list[str] = []
    others: dict[str, JsonValue] | None = None
    columns: list[ColumnMeta]

    @field_validator("interval_start", "interval_end", "as_of")
    @classmethod
    def _to_utc(cls, value: datetime | None) -> datetime | None:
        return None if value is None else value.astimezone(UTC)

    @model_validator(mode="after")
    def _check(self) -> Self:
        names = [c.name for c in self.columns]
        if len(set(names)) != len(names):
            raise ValueError("column names must be unique")
        for g in self.grain:
            if g not in names:
                raise ValueError(f"grain names no column: {g}")
        if self.vantage is not None and self.vantage.column not in {None, *names}:
            raise ValueError(f"vantage column names no column: {self.vantage.column}")
        if PRUNED in self.warnings:
            return self
        if self.vantage is None and any(c.facets.direction for c in self.columns):
            raise ValueError("a directed column requires a vantage")
        self._check_kind(names)
        return self

    def _check_kind(self, names: list[str]) -> None:
        has_ts = "ts" in names
        has_interval = self.interval_start is not None and self.interval_end is not None
        match self.kind:
            case "totals":
                ok = (
                    not has_ts
                    and has_interval
                    and self.bucket_s is None
                    and self.as_of is None
                )
            case "series":
                irregular = IRREGULAR in self.warnings
                ok = (
                    has_ts
                    and ("ts" in self.grain or not self.grain)
                    and has_interval
                    and self.as_of is None
                    and (self.bucket_s is not None or irregular)
                )
            case "events":
                ok = (
                    self.grain in (["event_id"], [])
                    and has_ts
                    and has_interval
                    and self.bucket_s is None
                    and self.as_of is None
                )
            case "snapshot":
                ok = (
                    not has_ts
                    and self.interval_start is None
                    and self.interval_end is None
                    and self.bucket_s is None
                    and self.as_of is not None
                )
        if not ok:
            raise ValueError(f"fields do not match kind {self.kind}")

    def column(self, name: str) -> ColumnMeta:
        """Return the column named *name*; raise ``KeyError`` when absent."""
        for c in self.columns:
            if c.name == name:
                return c
        raise KeyError(name)

    def pruned(self, names: Sequence[str]) -> Self:
        """Keep only the columns *names*, in that order, dropping what they orphan."""
        if len(set(names)) != len(names):
            raise ValueError("pruned names must be unique")
        columns = [self.column(n) for n in names]
        kept = {c.name for c in columns}
        warnings = list(self.warnings)
        grain = self.grain
        gone = next((g for g in self.grain if g not in kept), None)
        if gone is not None:
            grain = []
            warnings.append(f"grain dropped: {gone}")
        columns = [
            c.model_copy(update={"defined_at": None})
            if c.defined_at is not None and not kept.issuperset(c.defined_at)
            else c
            for c in columns
        ]
        vantage = self.vantage
        if (
            vantage is not None
            and vantage.column is not None
            and vantage.column not in kept
        ):
            vantage = None
        if PRUNED not in warnings:
            warnings.append(PRUNED)
        return self.model_copy(
            update={
                "columns": columns,
                "grain": grain,
                "warnings": warnings,
                "vantage": vantage,
            }
        )


def _dump_models(value: object) -> object:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json", by_alias=True, exclude_unset=True)
    if isinstance(value, dict):
        return {k: _dump_models(v) for k, v in value.items()}  # pyright: ignore[reportUnknownVariableType, reportUnknownMemberType]  # JSON-ish input
    if isinstance(value, list | tuple):
        return [_dump_models(v) for v in value]  # pyright: ignore[reportUnknownVariableType]  # JSON-ish input
    return value


def source_params(**params: object) -> dict[str, JsonValue]:
    """Return *params* as the JSON-able mapping a frame records in its source."""
    dumped = {k: _dump_models(v) for k, v in params.items()}
    return to_jsonable_python(dumped, by_alias=False)
