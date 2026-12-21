"""Frame and column metadata models (format ``pyvelo.frame/1``).

Terms used by every frame:

- entity: what one row describes, apart from time (an edge, a link, a path).
- keys: an entity's integer ID column and its parents' (a link: enterprise_id,
  edge_id, link_id); an event's is its logical ID (event_logical_id).
- grain: the columns that together are unique per row: the entity's keys, any
  dimension, and ``ts`` in a series.
- kind: series (a row per entity and time bucket, ``ts`` the bucket start),
  totals (a row per entity over the whole interval), events (a row per event,
  ``ts`` its time), snapshot (a row per entity's current state, read at
  ``as_of``), firewall_log (a row per firewall log entry, ``ts`` its time,
  newest first).

Column roles:

- id: an entity's integer ID (``edge_id``); frames join on these.
- label: another name for an entity (``edge_name``, ``edge_logical_id``).
- time: the timestamp that places a row in time (``ts``).
- dimension: a value the VCO breaks an entity's rows down by, not an entity
  itself (``traffic_type``); part of the grain of a series or totals frame.
- measure: a number measured or counted (``bytes_rx``, ``latency_ms``).
- attribute: any other property of the entity (``model_number``,
  ``last_contact``); never rolled up.

Measures:

- metric: a measure without its facets (``packet_loss_pct`` for
  ``packet_loss_pct_rx``).
- facet: an axis a metric's columns differ on: direction (rx, tx), stage
  (before, after SD-WAN), severity (fair, critical, total).
- vantage: the entity whose side directed measures are seen from; rx is what
  it received.
- stat: how the VCO computed a value (a p95, a sum).
- agg: how a value may be rolled up further; none forbids it.
- defined_at: the coarser grain a value belongs to when the frame repeats it on
  finer rows (a link's uptime on each of its traffic-type rows); roll it up
  once per that grain, never per row.

Presentation:

- display: presentation fields for a UI (a column's display name); never needed
  to read the values.
"""

from collections.abc import Mapping, Sequence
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

from pyvelo.client.paged import TruncationReason
from pyvelo.client.schemas.search import ReplyForm
from pyvelo.core.filters import Filter, SortKey
from pyvelo.core.identity import (
    ApplicationIdentity,
    EdgeIdentity,
    EnterpriseIdentity,
    GatewayIdentity,
    LinkIdentity,
    ProfileIdentity,
    SegmentIdentity,
)

FRAME_FORMAT: Final = "pyvelo.frame/1"

type Kind = Literal["series", "totals", "events", "snapshot", "firewall_log"]
type Role = Literal["id", "label", "time", "dimension", "measure", "attribute"]
type Unit = Literal[
    "ms",
    "s",
    "min",
    "pct",
    "bytes",
    "bps",
    "kbps",
    "packets",
    "count",
    "score",
    "dbm",
    "celsius",
]
type Stat = Literal["sum", "mean", "max", "min", "p95", "count", "last"]
type Agg = Literal["sum", "mean", "max", "min", "last", "none"]
type Direction = Literal["rx", "tx"]
type Stage = Literal["before", "after"]
type Severity = Literal["fair", "critical", "total"]
type VantageEntity = Literal["edge", "gateway", "enterprise"]
type FrameEntity = Literal[
    "enterprise",
    "edge",
    "gateway",
    "link",
    "interface",
    "path",
    "peer",
    "nsd_tunnel",
    "segment",
    "nni",
    "app",
    "isp",
    "app_category",
    "source_ip",
    "dest_ip",
    "dest_fqdn",
    "dest_domain",
    "dest_port",
    "event",
    "profile",
    "site",
    "nsd",
    "firewall_idps",
    "firewall_url_category",
    "firewall_malicious_ip",
    "firewall_url_reputation",
    "firewall_log_entry",
    "group",
]

ENTITY_KEYS: Final[Mapping[FrameEntity, tuple[str, ...]]] = {
    "enterprise": ("enterprise_id",),
    "edge": ("enterprise_id", "edge_id"),
    "gateway": ("gateway_id",),
    "link": ("enterprise_id", "edge_id", "link_id"),
    "interface": ("enterprise_id", "edge_id", "interface_name"),
    "path": (
        "enterprise_id",
        "edge_id",
        "peer_logical_id",
        "src_link_logical_id",
        "dst_link_logical_id",
    ),
    "peer": ("enterprise_id", "edge_id", "peer_logical_id"),
    "nsd_tunnel": ("enterprise_id", "nsd_logical_id", "nsd_public_ip"),
    "segment": ("enterprise_id", "segment_id"),
    "nni": ("enterprise_id", "gateway_logical_id", "segment_logical_id"),
    "app": ("enterprise_id", "edge_id", "app_id"),
    "isp": ("enterprise_id", "isp"),
    "app_category": ("enterprise_id", "app_category_id"),
    "source_ip": ("enterprise_id", "source_ip"),
    "dest_ip": ("enterprise_id", "dest_ip"),
    "dest_fqdn": ("enterprise_id", "dest_fqdn"),
    "dest_domain": ("enterprise_id", "dest_domain"),
    "dest_port": ("enterprise_id", "dest_port"),
    "event": ("event_logical_id",),
    "profile": ("enterprise_id", "profile_id"),
    "site": ("enterprise_id", "site_id"),
    "nsd": ("enterprise_id", "nsd_logical_id"),
    "firewall_idps": ("name", "edge_logical_id"),
    "firewall_url_category": ("name", "edge_logical_id"),
    "firewall_malicious_ip": ("name", "edge_logical_id"),
    "firewall_url_reputation": ("name", "edge_logical_id"),
    "firewall_log_entry": (),
    "group": (),
}

PEER_KINDS: Final[Mapping[FrameEntity, tuple[FrameEntity, ...]]] = {
    "peer": ("edge", "gateway")
}

type _FramedIdentity = (
    EdgeIdentity
    | LinkIdentity
    | GatewayIdentity
    | ProfileIdentity
    | SegmentIdentity
    | EnterpriseIdentity
    | ApplicationIdentity
)

IDENTITY_ENTITY: Final[Mapping[type[_FramedIdentity], FrameEntity]] = {
    EdgeIdentity: "edge",
    LinkIdentity: "link",
    GatewayIdentity: "gateway",
    ProfileIdentity: "profile",
    SegmentIdentity: "segment",
    EnterpriseIdentity: "enterprise",
    ApplicationIdentity: "app",
}

_NO_SUM_UNITS: Final = frozenset(
    {"ms", "pct", "bps", "kbps", "score", "dbm", "celsius"}
)
PRUNED: Final = "pruned"
IRREGULAR: Final = "irregular"
INTERVAL_AS_REQUESTED: Final = "interval as requested"
VANTAGE_UNKNOWN: Final = "vantage unknown: no enterprise_id"


class Facets(BaseModel, frozen=True, use_attribute_docstrings=True):
    """Which value of a measure along each facet axis a column holds."""

    direction: Direction | None = None
    """rx: received by the vantage entity; tx: sent by it."""
    stage: Stage | None = None
    """Before or after SD-WAN remediation."""
    severity: Severity | None = None
    """Degradation severity: fair, critical, or total of both."""

    @model_serializer(mode="wrap")
    def _drop_none(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        dumped: dict[str, Any] = handler(self)
        return {k: v for k, v in dumped.items() if v is not None}


class Display(BaseModel, frozen=True, use_attribute_docstrings=True):
    """How a UI shows a column; model-facing views may omit it."""

    name: str
    """Short human name for the column header, without the unit."""


class ColumnMeta(BaseModel, frozen=True, use_attribute_docstrings=True):
    """What one frame column holds and how it may be rolled up."""

    name: str
    """Column name."""
    role: Role
    """Part the column plays: id, label, time, dimension, measure or attribute."""
    unit: Unit | None = None
    """Unit of the values; null when unitless."""
    stat: Stat | None = None
    """How the VCO computed the value."""
    agg: Agg = "none"
    """How the value may be rolled up further; none forbids it."""
    weight_by: str | None = None
    """Column to weight a mean by when rolling it up."""
    metric: str | None = None
    """The measure without its facets, shared by its facet columns."""
    facets: Facets = Facets()
    """Which value of the metric this column holds."""
    defined_at: list[str] | None = None
    """Coarser grain the value belongs to; the frame repeats it on finer rows."""
    refers_to: FrameEntity | None = None
    """The entity an id or label column names; null when it names none."""
    description: str | None = None
    """One-line meaning of the column."""
    display: Display | None = None
    """Presentation fields; model-facing views may omit them."""

    @model_validator(mode="after")
    def _check(self) -> Self:
        if self.agg == "sum" and self.unit in _NO_SUM_UNITS:
            raise ValueError(f"{self.name}: a {self.unit} column cannot sum")
        if self.stat == "p95" and self.agg != "none":
            raise ValueError(f"{self.name}: a p95 column cannot be rolled up")
        if self.role == "measure" and self.metric is None:
            object.__setattr__(self, "metric", self.name)
        return self


class Vantage(BaseModel, frozen=True, use_attribute_docstrings=True):
    """The entity a frame's directed measures are seen from."""

    entity: VantageEntity
    """Kind of entity the measures are seen from."""
    id: int | None = None
    """ID of the fixed vantage: the entity queried."""
    name: str | None = None
    """Name of the fixed vantage."""
    column: str | None = None
    """Column holding each row's vantage, when it varies by row."""

    @model_validator(mode="after")
    def _one_of_id_and_column(self) -> Self:
        if (self.id is None) == (self.column is None):
            raise ValueError("a vantage sets exactly one of id and column")
        return self


class Source(BaseModel, frozen=True, use_attribute_docstrings=True):
    """The method and the JSON-able arguments a frame came from."""

    method: str
    """FrameReader method that built the frame."""
    params: dict[str, JsonValue]
    """Its arguments as given, JSON-able, enough to re-run the call."""


class AppliedSearch(BaseModel, frozen=True, use_attribute_docstrings=True):
    """A quick search a frame's read applied."""

    text: str
    """The search text as the caller gave it."""
    fields: list[str]
    """Request fields the VCO searched."""


class AppliedFilter(BaseModel, frozen=True, use_attribute_docstrings=True):
    """Where a frame's filter and sort were applied, and how far the read got."""

    sent: list[Filter]
    """Top-level filter parts the VCO applied, in the common filter form."""
    local: list[Filter] = []
    """Top-level filter parts pyvelo applied to the rows the VCO returned."""
    scanned: int | None = None
    """Rows read from the VCO, on a paged read."""
    matched: int | None = None
    """Rows kept, on a paged read."""
    truncated_reason: TruncationReason | None = None
    """Why a read did not return, or could not check it returned, every row; null
    when it did."""
    sort_sent: list[SortKey] = []
    """Sort keys the VCO applied, in order."""
    sort_local: list[SortKey] = []
    """Sort keys pyvelo applied after the VCO's, in order."""
    widened: list[Filter] = []
    """Conditions sent beside the filter to lift rows the VCO drops when filtered."""
    quick_search: AppliedSearch | None = None
    """The quick search sent beside the filter; null when the read had none."""

    @model_serializer(mode="wrap")
    def _drop_unread(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        dumped: dict[str, Any] = handler(self)
        if self.scanned is None:
            for name in ("scanned", "matched", "truncated_reason"):
                _ = dumped.pop(name, None)
        if not self.widened:
            _ = dumped.pop("widened", None)
        if self.quick_search is None:
            _ = dumped.pop("quick_search", None)
        return dumped


class FrameMeta(BaseModel, frozen=True, use_attribute_docstrings=True):
    """Self-description of a metric frame."""

    format: Literal["pyvelo.frame/1"] = FRAME_FORMAT
    """Metadata format version."""
    kind: Kind
    """Series, totals, events, firewall_log or snapshot; see the module legend."""
    entity: FrameEntity
    """What one row describes, apart from time."""
    grain: list[str]
    """Columns that together are unique per row."""
    enterprise_id: int | None = None
    """Enterprise the frame covers, when one."""
    interval_start: AwareDatetime | None = None
    """Start of the interval the VCO answered for, UTC."""
    interval_end: AwareDatetime | None = None
    """End of the interval the VCO answered for, UTC."""
    bucket_s: int | None = None
    """Series bucket size in seconds; null when samples are irregular."""
    as_of: AwareDatetime | None = None
    """When a snapshot's state was read, UTC."""
    source: Source
    """The call that produced the frame."""
    vantage: Vantage | None = None
    """Whose side directed (rx/tx) measures are seen from."""
    warnings: list[str] = []
    """Caveats about the rows, such as truncation or unresolved IDs."""
    others: dict[str, JsonValue] | None = None
    """The VCO's aggregate others row, kept out of the rows."""
    reply_form: ReplyForm | None = None
    """Which search reply form served a firewall log's rows; null on other frames."""
    filters: AppliedFilter | None = None
    """Where the caller's filter and sort were applied; null when neither was given."""
    columns: list[ColumnMeta]
    """Metadata of each column, in frame order."""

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
        if (
            self.vantage is None
            and VANTAGE_UNKNOWN not in self.warnings
            and any(c.facets.direction for c in self.columns)
        ):
            raise ValueError("a directed column requires a vantage")
        self._check_kind(names)
        return self

    def _check_kind(self, names: list[str]) -> None:
        if self.reply_form is not None and self.kind != "firewall_log":
            raise ValueError("a reply form belongs to a firewall_log frame")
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
                    self.grain in (["event_logical_id"], [])
                    and has_ts
                    and has_interval
                    and self.bucket_s is None
                    and self.as_of is None
                )
            case "firewall_log":
                ok = (
                    has_ts
                    and self.column("ts").role == "time"
                    and self.grain == []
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
