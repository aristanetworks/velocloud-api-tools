"""Read declarations: what each ``FrameReader`` read returns, filters and calls.

- variant: the output one argument picks, by its value (``group_by``) or by
  whether it is given (``edge_id`` of the NSD read).
- call shape: one (one VCO call), per_page (one per page of a paged list),
  per_bucket (one ranking call over the interval, then one per bucket).
- lookup: a name lookup (``pyvelo.frames._names``) and when it loads: always,
  with_rows (only when the VCO returned rows) or id_filter (only when the
  filters name an ID field).
"""

from __future__ import annotations

# ruff: noqa: TC001  # get_type_hints on the declaration types resolves every name
import functools
import inspect
import weakref
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Final, Literal, Never, get_args

from pyvelo.client.enums.metrics import (
    AggregateEdgeLinkMetric,
    BasicMetricViewBy,
    GatewayStatusMetric,
    LinkMetric,
    PathSeriesViewBy,
    SdwanPeerPathMetric,
    StatusMetric,
)
from pyvelo.client.enums.monitoring import DegradationViewBy
from pyvelo.client.filters.spec import FilterSpec
from pyvelo.client.filters.translate import in_reaches_vco
from pyvelo.client.groups.enterprise import EnterpriseGroup
from pyvelo.client.groups.link_quality_event import LinkQualityEventGroup
from pyvelo.client.groups.metrics import MetricsGroup
from pyvelo.client.groups.monitoring import MonitoringGroup
from pyvelo.client.operations import vco_method_of
from pyvelo.client.operations.event import ENTERPRISE_EVENT_READS
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.enterprise import EDGE_LINK_FILTERS, GetEnterpriseEdges
from pyvelo.client.schemas.event import EVENT_READ_FILTERS
from pyvelo.client.schemas.firewall_log_filter_spec import firewall_log_spec
from pyvelo.client.schemas.metrics import (
    GetEnterpriseFlowMetrics,
)
from pyvelo.client.schemas.monitoring import (
    GetLinkDegradationDetails,
    GetLinkDegradationSummary,
    GetLinkFlapSummary,
    GetLinkInsightsOverview,
)
from pyvelo.client.schemas.search import ReplyForm
from pyvelo.frames._events import EVENTS
from pyvelo.frames._firewall import (
    EDGE_FIREWALL_CALLS,
    EDGE_TAKES,
    ENTERPRISE_FIREWALL_CALLS,
    ENTERPRISE_TAKES,
    FILTERED_FIREWALL,
    FIREWALL_OUTPUTS,
    IDPS_SERIES,
    WITH_COLUMNS,
    with_output,
)
from pyvelo.frames._firewall_log import FIREWALL_LOG
from pyvelo.frames._flow import (
    EDGE_FLOW_PARENTS,
    EDGE_FLOW_SERIES_CALLS,
    EDGE_FLOW_TOTALS_CALLS,
    ENTERPRISE_FLOW_PARENTS,
    ENTERPRISE_NAMES,
    FLOW_NAMES,
    flow_output,
    measure_columns,
)
from pyvelo.frames._flow_columns import (
    EDGE_GROUPS,
    EDGE_SERIES_GROUPS,
    ENTERPRISE_GROUPS,
)
from pyvelo.frames._health import (
    EDGE_HEALTH,
    GATEWAY_HEALTH,
    health_series,
    health_series_measures,
    health_totals,
    health_totals_measures,
)
from pyvelo.frames._interface import (
    interface_measures,
    interface_series,
    interface_totals,
)
from pyvelo.frames._inventory import EDGES, LINKS, PROFILE_COLUMNS
from pyvelo.frames._link import (
    aggregate_link,
    edge_link_series,
    edge_link_totals,
    link_measures,
)
from pyvelo.frames._link_insights import (
    DEGRADATION_MEASURES,
    DETAILS,
    OVERVIEW,
    RESOLVED_VIEWS,
    degradation_summary,
    flap_summary,
)
from pyvelo.frames._link_insights_series import bucket_series
from pyvelo.frames._names import NameLookup
from pyvelo.frames._nni import nni_measures, nni_series, nni_totals
from pyvelo.frames._nsd import nsd_measures, nsd_metrics, nsd_series
from pyvelo.frames._path import path_measures, path_series, path_totals
from pyvelo.frames._qoe import QOE_SERIES
from pyvelo.frames.columns import Col, Output
from pyvelo.frames.enums import EnterpriseFirewallType, FirewallType, FlowGroupBy
from pyvelo.frames.frame import Frame
from pyvelo.frames.id_columns import SHARED_COLUMNS
from pyvelo.frames.meta import FrameEntity, Kind

type Shape = Literal["one", "per_page", "per_bucket"]
type LookupWhen = Literal["always", "with_rows", "id_filter"]
type InApplied = Literal["vco", "pyvelo", "refused"]
type AnySpec = FilterSpec[Any]  # invariant in its wire form, which differs per read


class Presence(StrEnum):
    """Whether an optional argument was given."""

    GIVEN = "given"
    ABSENT = "absent"


@dataclass(frozen=True)
class ByValue[V: StrEnum]:
    """The output varies with the value of *argument*; None picks *when_none*."""

    argument: str
    """The parameter whose value is the variant."""
    when_none: V | None = None
    """The variant an argument of None picks."""


@dataclass(frozen=True)
class ByPresence:
    """The output varies with whether *argument* is given (not None)."""

    argument: str
    """The optional parameter whose presence is the variant."""


@dataclass(frozen=True)
class Calls:
    """The VCO methods a read may call and how many calls it makes."""

    methods: tuple[str, ...]
    """Every VCO method the read may call."""
    shape: Shape
    """How many calls: one, one per page, or one ranking call and one per bucket."""
    by_arguments: bool = False
    """Which of ``methods`` the read calls depends on its arguments."""

    def __post_init__(self) -> None:
        """Refuse ``by_arguments`` on a read of one method."""
        if self.by_arguments and len(self.methods) < 2:  # noqa: PLR2004 (a choice needs two methods)
            raise ValueError(f"by_arguments with the one method {self.methods}")


@dataclass(frozen=True)
class Lookup[V: StrEnum = Never]:
    """A name lookup a read loads, and when."""

    names: NameLookup
    """What the lookup loads."""
    when: LookupWhen
    """When it loads: always, only with rows, or only for an ID filter."""
    variants: frozenset[V] | None = None
    """The variants it loads for; None for every variant."""


@dataclass(frozen=True)
class EntityFilter:
    """A filter field that names an entity, and where an ``in`` on it is applied."""

    field: str
    """The filter field's name, also a column's."""
    entity: FrameEntity
    """The entity its values name."""
    in_applied: InApplied
    """Where an ``in`` condition on it is applied: by the VCO, by pyvelo, or refused."""
    under: StrEnum | ReplyForm | None
    """The variant or reply form whose spec holds it.

    None when the read has one filter spec.
    """


@dataclass(frozen=True, kw_only=True)
class ReadDecl[V: StrEnum = Never]:
    """A read's output entity, kind and columns, its filters and its VCO calls."""

    kind: Kind
    """The kind of every frame the read returns."""
    output: Output | Mapping[V, Output]
    """The read's output, or its output per variant."""
    calls: Calls
    """The VCO calls the read makes, besides its lookups."""
    variants_by: ByValue[V] | ByPresence | None = None
    """The argument that picks the variant; None when the read has one output."""
    picked_by: Mapping[str, tuple[Col, ...]] = field(default_factory=dict)
    """Each argument that picks columns (a list of them, or a flag adding them)."""
    filters: AnySpec | Mapping[V, AnySpec] | Mapping[ReplyForm, AnySpec] | None = None
    """The spec of ``filters``, per variant or reply form when they differ."""
    lookups: tuple[Lookup[V], ...] = ()
    """The name lookups the read loads."""

    def __post_init__(self) -> None:
        """Refuse variants that do not fit ``variants_by``, and undeclared columns."""
        keys = self.variants
        match self.variants_by:
            case None:
                fits = isinstance(self.output, Output)
            case ByPresence():
                fits = set(keys) == set(Presence)
            case ByValue(when_none=when_none):
                fits = bool(keys) and (when_none is None or when_none in keys)
        if not fits:
            raise ValueError(
                f"variants {sorted(map(str, keys))} do not fit variants_by"
            )
        names = {c.name for output in self.outputs for c in output.columns}
        for argument, columns in self.picked_by.items():
            stray = sorted({c.name for c in columns} - names)
            if stray:
                raise ValueError(f"{argument} picks undeclared columns {stray}")
        for lookup in self.lookups:
            if lookup.variants is not None and not lookup.variants <= set(keys):
                raise ValueError(f"lookup {lookup.names} names an unknown variant")

    @property
    def variants(self) -> tuple[V, ...]:
        """The variants, in declaration order; none when the read has one output."""
        return () if isinstance(self.output, Output) else tuple(self.output)

    @property
    def outputs(self) -> tuple[Output, ...]:
        """Every output the read can return."""
        if isinstance(self.output, Output):
            return (self.output,)
        return tuple(self.output.values())

    def variant(self, arguments: Mapping[str, object]) -> V | None:
        """The variant the read's bound *arguments* pick; None for one output."""
        match self.variants_by:
            case None:
                return None
            case ByPresence(argument=name):
                presence = (
                    Presence.ABSENT if arguments[name] is None else Presence.GIVEN
                )
                return self._variant(presence)
            case ByValue(argument=name, when_none=when_none):
                value = arguments[name]
                return when_none if value is None else self._variant(value)

    def _variant(self, value: object) -> V:
        found = next((v for v in self.variants if v == value), None)
        if found is None:
            raise FrameDeclarationError(f"{value!r} is not a variant")
        return found

    def output_for(self, arguments: Mapping[str, object]) -> Output:
        """The output the read's bound *arguments* pick."""
        if isinstance(self.output, Output):
            return self.output
        variant = self.variant(arguments)
        if variant is None:
            raise FrameDeclarationError("no variant picked")
        return self.output[variant]


type AnyReadDecl = (
    ReadDecl[Never]
    | ReadDecl[FlowGroupBy]
    | ReadDecl[BasicMetricViewBy]
    | ReadDecl[PathSeriesViewBy]
    | ReadDecl[Presence]
    | ReadDecl[FirewallType]
    | ReadDecl[EnterpriseFirewallType]
    | ReadDecl[DegradationViewBy]
)


class FrameDeclarationError(Exception):
    """A frame a read returned differs from the read's declaration."""


def _check_frame(
    decl: AnyReadDecl, frame: Frame, arguments: Mapping[str, object]
) -> None:
    meta = frame.meta
    if meta is None:
        raise FrameDeclarationError("the frame has no metadata")
    output = decl.output_for(arguments)
    problems: list[str] = []
    if meta.kind != decl.kind:
        problems.append(f"kind {meta.kind}, declared {decl.kind}")
    if meta.entity != output.entity:
        problems.append(f"entity {meta.entity}, declared {output.entity}")
    declared_refers = {c.name: c.meta.refers_to for c in output.columns}
    for column in meta.columns:
        if column.name not in declared_refers:
            problems.append(f"column {column.name} is not declared")
        elif column.refers_to != declared_refers[column.name]:
            problems.append(
                f"column {column.name} refers to {column.refers_to}, "
                f"declared {declared_refers[column.name]}"
            )
    if problems:
        raise FrameDeclarationError("; ".join(problems))


type _Read = Callable[..., Awaitable[Frame]]

_DECLARED: Final[weakref.WeakKeyDictionary[_Read, AnyReadDecl]] = (
    weakref.WeakKeyDictionary()
)


def declared[**P](
    decl: AnyReadDecl,
) -> Callable[[Callable[P, Awaitable[Frame]]], Callable[P, Awaitable[Frame]]]:
    """Declare a read by *decl*, and check every frame it returns against it."""

    def wrap(read: Callable[P, Awaitable[Frame]]) -> Callable[P, Awaitable[Frame]]:
        signature = inspect.signature(read)

        @functools.wraps(read)
        async def checked(*args: P.args, **kwargs: P.kwargs) -> Frame:
            frame = await read(*args, **kwargs)
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            try:
                _check_frame(decl, frame, bound.arguments)
            except FrameDeclarationError as error:
                raise FrameDeclarationError(f"{read.__name__}: {error}") from error
            return frame

        _DECLARED[checked] = decl
        return checked

    return wrap


def declaration_of(method: _Read) -> AnyReadDecl | None:
    """The declaration of the read *method*; None when it is not declared."""
    return _DECLARED.get(method)


def _in_applied(spec: AnySpec, name: str) -> InApplied:
    field_ = spec.field(name)
    if "in" not in field_.effective_ops:
        return "refused"
    if in_reaches_vco(spec, name):
        return "vco"
    if spec.ranked or spec.item_type is None or field_.vco_only:
        return "refused"
    return "pyvelo"


def _spec_filters(
    spec: AnySpec,
    refers: Mapping[str, FrameEntity],
    under: StrEnum | ReplyForm | None,
) -> list[EntityFilter]:
    return [
        EntityFilter(f.name, entity, _in_applied(spec, f.name), under)
        for f in spec.fields
        if (entity := refers.get(f.name)) is not None
    ]


def _refers(columns: Iterable[Col]) -> dict[str, FrameEntity]:
    return {c.name: c.meta.refers_to for c in columns if c.meta.refers_to is not None}


_SHARED_REFERS: Final = _refers(SHARED_COLUMNS)


def _output_refers(outputs: Iterable[Output]) -> dict[str, FrameEntity]:
    return _SHARED_REFERS | _refers(c for output in outputs for c in output.columns)


def entity_filters(decl: AnyReadDecl) -> tuple[EntityFilter, ...]:
    """The filter fields of *decl* named as an ID or label column, the read's own first.

    A field no column of the read names, such as ``edge_id`` of the link insights
    overview, takes the entity of the shared ID and label column of its name.
    """
    filters = decl.filters
    if filters is None:
        return ()
    every = _output_refers(decl.outputs)
    if not isinstance(filters, Mapping):
        return tuple(_spec_filters(filters, every, None))
    output_by_variant: dict[StrEnum, Output] = (
        {} if isinstance(decl.output, Output) else dict(decl.output.items())
    )
    found: list[EntityFilter] = []
    for key, spec in filters.items():
        output = output_by_variant.get(key) if isinstance(key, StrEnum) else None
        refers = every if output is None else _output_refers([output])
        found.extend(_spec_filters(spec, refers, key))
    return tuple(found)


def _lookups_by_variant[V: StrEnum](
    table: Mapping[V, tuple[NameLookup, ...]], when: LookupWhen
) -> tuple[Lookup[V], ...]:
    variants: dict[NameLookup, set[V]] = {}
    for variant, names in table.items():
        for name in names:
            variants.setdefault(name, set()).add(variant)
    return tuple(
        Lookup(name, when, frozenset(found)) for name, found in variants.items()
    )


def _methods(calls: Iterable[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(calls))


def _methods_of(*operations: Callable[..., object] | str) -> tuple[str, ...]:
    return tuple(op if isinstance(op, str) else vco_method_of(op) for op in operations)


_EDGES_LINKS_WITH_ROWS: Final = (Lookup("edges_links", "with_rows"),)
_EDGES_LINKS_ON_ID_FILTER: Final = Lookup("edges_links", "id_filter")
_EDGES_LINKS_ALWAYS: Final = (Lookup("edges_links", "always"),)
_FLOW_MEASURES: Final = tuple(measure_columns(None))
_LINK_MEASURES: Final = tuple(link_measures(None, LinkMetric))
_INTERFACE_MEASURES: Final = tuple(interface_measures(None))
_PATH_METRICS: Final = tuple(SdwanPeerPathMetric)
_NNI_MEASURES: Final = tuple(nni_measures(None))

EDGE_FLOW_METRICS: Final = ReadDecl(
    kind="totals",
    variants_by=ByValue[FlowGroupBy]("group_by"),
    output={
        g: flow_output(group, EDGE_FLOW_PARENTS, _FLOW_MEASURES, series=False)
        for g, group in EDGE_GROUPS.items()
    },
    picked_by={"metrics": _FLOW_MEASURES},
    filters={g: call.filters for g, call in EDGE_FLOW_TOTALS_CALLS.items()},
    calls=Calls(
        _methods(c.method for c in EDGE_FLOW_TOTALS_CALLS.values()),
        "one",
        by_arguments=True,
    ),
    lookups=_lookups_by_variant(FLOW_NAMES, "always"),
)

EDGE_FLOW_SERIES: Final = ReadDecl(
    kind="series",
    variants_by=ByValue[FlowGroupBy]("group_by"),
    output={
        g: flow_output(group, EDGE_FLOW_PARENTS, _FLOW_MEASURES, series=True)
        for g, group in EDGE_SERIES_GROUPS.items()
    },
    picked_by={"metrics": _FLOW_MEASURES},
    filters={g: call.filters for g, call in EDGE_FLOW_SERIES_CALLS.items()},
    calls=Calls(
        _methods(c.method for c in EDGE_FLOW_SERIES_CALLS.values()),
        "one",
        by_arguments=True,
    ),
    lookups=_lookups_by_variant(FLOW_NAMES, "always"),
)

ENTERPRISE_FLOW_METRICS: Final = ReadDecl(
    kind="totals",
    variants_by=ByValue[BasicMetricViewBy]("view_by"),
    output={
        v: flow_output(group, ENTERPRISE_FLOW_PARENTS, _FLOW_MEASURES, series=False)
        for v, group in ENTERPRISE_GROUPS.items()
    },
    picked_by={"metrics": _FLOW_MEASURES},
    filters=GetEnterpriseFlowMetrics.filterable,
    calls=Calls(_methods_of(MetricsGroup.get_enterprise_flow_metrics.method), "one"),
    lookups=(
        *_lookups_by_variant(ENTERPRISE_NAMES, "always"),
        Lookup("edges_links", "id_filter"),
    ),
)

EDGE_LINK_METRICS: Final = ReadDecl(
    kind="totals",
    output=edge_link_totals(_LINK_MEASURES),
    picked_by={"metrics": _LINK_MEASURES},
    calls=Calls(_methods_of(MetricsGroup.get_edge_link_metrics.method), "one"),
    lookups=_EDGES_LINKS_WITH_ROWS,
)

EDGE_LINK_SERIES: Final = ReadDecl(
    kind="series",
    output=edge_link_series(_LINK_MEASURES),
    picked_by={"metrics": _LINK_MEASURES},
    calls=Calls(_methods_of(MetricsGroup.get_edge_link_series.method), "one"),
    lookups=_EDGES_LINKS_WITH_ROWS,
)

_AGGREGATE_MEASURES: Final = tuple(link_measures(None, AggregateEdgeLinkMetric))

AGGREGATE_LINK_METRICS: Final = ReadDecl(
    kind="totals",
    output=aggregate_link(_AGGREGATE_MEASURES),
    picked_by={"metrics": _AGGREGATE_MEASURES},
    calls=Calls(
        _methods_of(MonitoringGroup.get_aggregate_edge_link_metrics.method), "one"
    ),
)

EDGE_INTERFACE_METRICS: Final = ReadDecl(
    kind="totals",
    output=interface_totals(_INTERFACE_MEASURES),
    picked_by={"metrics": _INTERFACE_MEASURES},
    calls=Calls(
        _methods_of(MetricsGroup.get_edge_network_interface_metrics.method), "one"
    ),
    lookups=_EDGES_LINKS_WITH_ROWS,
)

EDGE_INTERFACE_SERIES: Final = ReadDecl(
    kind="series",
    output=interface_series(_INTERFACE_MEASURES),
    picked_by={"metrics": _INTERFACE_MEASURES},
    calls=Calls(
        _methods_of(MetricsGroup.get_edge_network_interface_series.method), "one"
    ),
    lookups=_EDGES_LINKS_WITH_ROWS,
)

_PATH_MEASURES: Final = tuple(path_measures(_PATH_METRICS))

EDGE_PATH_METRICS: Final = ReadDecl(
    kind="totals",
    output=path_totals(_PATH_MEASURES),
    picked_by={"metrics": _PATH_MEASURES},
    calls=Calls(
        _methods_of(MetricsGroup.get_edge_sdwan_peer_path_metrics.method), "one"
    ),
    lookups=_EDGES_LINKS_WITH_ROWS,
)

EDGE_PATH_SERIES: Final = ReadDecl(
    kind="series",
    variants_by=ByValue("view_by", when_none=PathSeriesViewBy.PATH),
    output={
        view: path_series(
            path_measures(_PATH_METRICS, peer=view == PathSeriesViewBy.PEER), view
        )
        for view in PathSeriesViewBy
    },
    picked_by={"metrics": _PATH_MEASURES},
    calls=Calls(
        _methods_of(MetricsGroup.get_edge_sdwan_peer_path_series.method), "one"
    ),
    lookups=(Lookup("edges_links", "with_rows"),),
)


def _nsd_output(presence: Presence) -> Output:
    edge = presence is Presence.GIVEN
    return nsd_series(nsd_measures(nsd_metrics(None, edge=edge)), edge=edge)


NSD_TUNNEL_METRICS: Final = ReadDecl(
    kind="series",
    variants_by=ByPresence("edge_id"),
    output={presence: _nsd_output(presence) for presence in Presence},
    picked_by={"metrics": tuple(nsd_measures(nsd_metrics(None, edge=False)))},
    calls=Calls(
        _methods_of(
            MetricsGroup.get_nsd_tunnel_stats.method,
            MetricsGroup.get_nsd_edge_tunnel_stats.method,
        ),
        "one",
        by_arguments=True,
    ),
    lookups=(Lookup("edges_links", "with_rows", frozenset({Presence.GIVEN})),),
)

EDGE_FIREWALL_METRICS: Final = ReadDecl(
    kind="totals",
    variants_by=ByValue[FirewallType]("type_"),
    output={t: FIREWALL_OUTPUTS[EnterpriseFirewallType(t)] for t in FirewallType},
    filters={t: EDGE_FIREWALL_CALLS[t].filters for t in EDGE_TAKES["filters"]},
    calls=Calls(
        _methods(c.method for c in EDGE_FIREWALL_CALLS.values()),
        "one",
        by_arguments=True,
    ),
)

EDGE_FIREWALL_SERIES: Final = ReadDecl(
    kind="series",
    output=IDPS_SERIES,
    calls=Calls(_methods_of(MetricsGroup.get_edge_firewall_idps_series.method), "one"),
)


def _enterprise_firewall_output(type_: EnterpriseFirewallType) -> Output:
    takes_with = type_ in ENTERPRISE_TAKES["with_"]
    return with_output(
        FIREWALL_OUTPUTS[type_], list(WITH_COLUMNS) if takes_with else None
    )


ENTERPRISE_FIREWALL_METRICS: Final = ReadDecl(
    kind="totals",
    variants_by=ByValue[EnterpriseFirewallType]("type_"),
    output={t: _enterprise_firewall_output(t) for t in EnterpriseFirewallType},
    picked_by={"with_": tuple(WITH_COLUMNS.values())},
    filters={
        t: ENTERPRISE_FIREWALL_CALLS[t].filters for t in ENTERPRISE_TAKES["filters"]
    },
    calls=Calls(
        _methods(
            (
                *(c.method for c in ENTERPRISE_FIREWALL_CALLS.values()),
                MetricsGroup.get_enterprise_firewall_edge_count_metrics.method,
            )
        ),
        "one",
        by_arguments=True,
    ),
    lookups=(Lookup("edges_links", "id_filter", FILTERED_FIREWALL),),
)

_EDGE_HEALTH_TOTALS: Final = tuple(health_totals_measures(list(StatusMetric)))
_EDGE_HEALTH_SAMPLES: Final = tuple(health_series_measures(list(StatusMetric)))
_GATEWAY_HEALTH_TOTALS: Final = tuple(health_totals_measures(list(GatewayStatusMetric)))
_GATEWAY_HEALTH_SAMPLES: Final = tuple(
    health_series_measures(list(GatewayStatusMetric))
)

EDGE_HEALTH_METRICS: Final = ReadDecl(
    kind="totals",
    output=health_totals(EDGE_HEALTH, _EDGE_HEALTH_TOTALS),
    picked_by={"metrics": _EDGE_HEALTH_TOTALS},
    calls=Calls(_methods_of(MetricsGroup.get_edge_status_metrics.method), "one"),
    lookups=_EDGES_LINKS_ALWAYS,
)

EDGE_HEALTH_SERIES: Final = ReadDecl(
    kind="series",
    output=health_series(EDGE_HEALTH, _EDGE_HEALTH_SAMPLES),
    picked_by={"metrics": _EDGE_HEALTH_SAMPLES},
    calls=Calls(_methods_of(MetricsGroup.get_edge_status_series.method), "one"),
    lookups=_EDGES_LINKS_WITH_ROWS,
)

GATEWAY_HEALTH_METRICS: Final = ReadDecl(
    kind="totals",
    output=health_totals(GATEWAY_HEALTH, _GATEWAY_HEALTH_TOTALS),
    picked_by={"metrics": _GATEWAY_HEALTH_TOTALS},
    calls=Calls(_methods_of(MetricsGroup.get_gateway_status_metrics.method), "one"),
)

GATEWAY_HEALTH_SERIES: Final = ReadDecl(
    kind="series",
    output=health_series(GATEWAY_HEALTH, _GATEWAY_HEALTH_SAMPLES),
    picked_by={"metrics": _GATEWAY_HEALTH_SAMPLES},
    calls=Calls(_methods_of(MetricsGroup.get_gateway_status_series.method), "one"),
)

EDGE_QOE_SERIES: Final = ReadDecl(
    kind="series",
    output=QOE_SERIES,
    calls=Calls(
        _methods_of(LinkQualityEventGroup.GET_LINK_QUALITY_EVENTS_METHOD), "one"
    ),
    lookups=_EDGES_LINKS_WITH_ROWS,
)

_SEGMENTS_WITH_ROWS: Final = (Lookup("segments", "with_rows"),)

NNI_METRICS: Final = ReadDecl(
    kind="totals",
    output=nni_totals(_NNI_MEASURES),
    picked_by={"metrics": _NNI_MEASURES},
    calls=Calls(_methods_of(MonitoringGroup.get_enterprise_nni_metrics.method), "one"),
    lookups=_SEGMENTS_WITH_ROWS,
)

NNI_SERIES: Final = ReadDecl(
    kind="series",
    output=nni_series(_NNI_MEASURES),
    picked_by={"metrics": _NNI_MEASURES},
    calls=Calls(_methods_of(MonitoringGroup.get_enterprise_nni_series.method), "one"),
    lookups=_SEGMENTS_WITH_ROWS,
)

COLLECT_EVENTS: Final = ReadDecl(
    kind="events",
    output=EVENTS,
    filters=EVENT_READ_FILTERS,
    calls=Calls(ENTERPRISE_EVENT_READS, "per_page"),
)

COLLECT_FIREWALL_LOGS: Final = ReadDecl(
    kind="firewall_log",
    output=FIREWALL_LOG,
    filters={form: firewall_log_spec(form) for form in get_args(ReplyForm.__value__)},
    calls=Calls(
        _methods_of(
            EnterpriseGroup.get_enterprise.method, VcoClientProtocol.get_firewall_logs
        ),
        "per_page",
    ),
)

COLLECT_EDGES: Final = ReadDecl(
    kind="snapshot",
    output=EDGES,
    picked_by={"with_profile": PROFILE_COLUMNS},
    filters=GetEnterpriseEdges.filterable,
    calls=Calls(
        _methods_of(
            EnterpriseGroup.get_enterprise_edges.method,
            EnterpriseGroup.get_enterprise_edge_list.method,
        ),
        "per_page",
        by_arguments=True,
    ),
)

COLLECT_LINKS: Final = ReadDecl(
    kind="snapshot",
    output=LINKS,
    filters=EDGE_LINK_FILTERS,
    calls=Calls(
        _methods_of(EnterpriseGroup.get_enterprise_edge_links.method), "per_page"
    ),
)

LINK_INSIGHTS_OVERVIEW: Final = ReadDecl(
    kind="totals",
    output=OVERVIEW,
    filters=GetLinkInsightsOverview.filterable,
    calls=Calls(_methods_of(MonitoringGroup.GET_LINK_INSIGHTS_OVERVIEW_METHOD), "one"),
    lookups=(_EDGES_LINKS_ON_ID_FILTER,),
)

_INSIGHTS_LOOKUPS: Final[tuple[Lookup[DegradationViewBy], ...]] = (
    Lookup("edges_links", "always", RESOLVED_VIEWS),
    Lookup("edges_links", "id_filter"),
)

LINK_DEGRADATION_SUMMARY: Final = ReadDecl(
    kind="totals",
    variants_by=ByValue[DegradationViewBy]("view_by"),
    output={view: degradation_summary(view) for view in DegradationViewBy},
    picked_by={"with_": DEGRADATION_MEASURES},
    filters=GetLinkDegradationSummary.filterable,
    calls=Calls(
        _methods_of(MonitoringGroup.GET_LINK_DEGRADATION_SUMMARY_METHOD), "one"
    ),
    lookups=_INSIGHTS_LOOKUPS,
)

LINK_FLAP_SUMMARY: Final = ReadDecl(
    kind="totals",
    variants_by=ByValue[DegradationViewBy]("view_by"),
    output={view: flap_summary(view) for view in DegradationViewBy},
    filters=GetLinkFlapSummary.filterable,
    calls=Calls(_methods_of(MonitoringGroup.GET_LINK_FLAP_SUMMARY_METHOD), "one"),
    lookups=_INSIGHTS_LOOKUPS,
)

LINK_DEGRADATION_SERIES: Final = ReadDecl(
    kind="series",
    variants_by=ByValue[DegradationViewBy]("view_by"),
    output={
        view: bucket_series(degradation_summary(view)) for view in DegradationViewBy
    },
    picked_by={"with_": DEGRADATION_MEASURES},
    filters=GetLinkDegradationSummary.filterable,
    calls=Calls(
        _methods_of(MonitoringGroup.GET_LINK_DEGRADATION_SUMMARY_METHOD), "per_bucket"
    ),
    lookups=_INSIGHTS_LOOKUPS,
)

LINK_FLAP_SERIES: Final = ReadDecl(
    kind="series",
    variants_by=ByValue[DegradationViewBy]("view_by"),
    output={view: bucket_series(flap_summary(view)) for view in DegradationViewBy},
    filters=GetLinkFlapSummary.filterable,
    calls=Calls(
        _methods_of(MonitoringGroup.GET_LINK_FLAP_SUMMARY_METHOD), "per_bucket"
    ),
    lookups=_INSIGHTS_LOOKUPS,
)

COLLECT_LINK_DEGRADATION_DETAILS: Final = ReadDecl(
    kind="totals",
    output=DETAILS,
    filters=GetLinkDegradationDetails.filterable,
    calls=Calls(
        _methods_of(MonitoringGroup.get_link_degradation_details.method), "per_page"
    ),
    lookups=_EDGES_LINKS_ALWAYS,
)
