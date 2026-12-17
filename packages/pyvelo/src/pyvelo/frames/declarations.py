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
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final, Literal, Protocol, get_args

from pyvelo.client.enums.metrics import (
    AggregateEdgeLinkMetric,
    GatewayStatusMetric,
    LinkMetric,
    PathSeriesViewBy,
    SdwanPeerPathMetric,
    StatusMetric,
)
from pyvelo.client.enums.monitoring import DegradationViewBy
from pyvelo.client.filters.spec import Client, Field, Param, Server
from pyvelo.client.filters.translate import PARAM_OPS
from pyvelo.client.schemas.enterprise import EDGE_LINK_FILTERS, GetEnterpriseEdges
from pyvelo.client.schemas.event import GetEnterpriseEvents
from pyvelo.client.schemas.firewall_log import FIREWALL_LOG_RESOURCE
from pyvelo.client.schemas.firewall_log_filter_spec import firewall_log_spec
from pyvelo.client.schemas.metrics import (
    GetEdgeAppLinkMetrics,
    GetEdgeAppLinkSeries,
    GetEdgeAppMetrics,
    GetEdgeAppSeries,
    GetEdgeCategoryMetrics,
    GetEdgeCategorySeries,
    GetEdgeDeviceMetrics,
    GetEdgeDeviceSeries,
    GetEdgeFirewallIdpsMetrics,
    GetEdgeFirewallMaliciousIpMetrics,
    GetEdgeFirewallUrlCategoryMetrics,
    GetEdgeFirewallUrlReputationMetrics,
    GetEdgeSegmentMetrics,
    GetEdgeSegmentSeries,
    GetEnterpriseFirewallEdgeSummaryMetrics,
    GetEnterpriseFirewallIdpsMetrics,
    GetEnterpriseFirewallMaliciousIpMetrics,
    GetEnterpriseFirewallUrlCategoryMetrics,
    GetEnterpriseFirewallUrlReputationMetrics,
    GetEnterpriseFlowMetrics,
    dest_filterable,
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
    ENTERPRISE_TAKES,
    FIREWALL_OUTPUTS,
    IDPS_SERIES,
    WITH_COLUMNS,
    with_output,
)
from pyvelo.frames._firewall_log import FIREWALL_LOG
from pyvelo.frames._flow import (
    DEST_ATTRIBUTE,
    EDGE_FLOW_PARENTS,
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
from pyvelo.frames._inventory import EDGES, LINKS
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
type Variant = StrEnum | None
type SpecKey = StrEnum | ReplyForm
type InApplied = Literal["vco", "pyvelo", "refused"]


class FilterFields(Protocol):
    """A filter spec's fields, whatever form the VCO takes them in."""

    @property
    def fields(self) -> tuple[Field, ...]:
        """The filterable fields."""
        ...


type ReadFilters = FilterFields | Mapping[SpecKey, FilterFields] | None


class Presence(StrEnum):
    """Whether an optional argument was given."""

    GIVEN = "given"
    ABSENT = "absent"


@dataclass(frozen=True)
class ByValue:
    """The output varies with the value of *argument*; None picks *when_none*."""

    argument: str
    """The parameter whose value is the variant."""
    when_none: StrEnum | None = None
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
    """Every VCO method the read may call; a variant may call one of them."""
    shape: Shape
    """How many calls: one, one per page, or one ranking call and one per bucket."""


@dataclass(frozen=True)
class Lookup:
    """A name lookup a read loads, and when."""

    names: NameLookup
    """What the lookup loads."""
    when: LookupWhen
    """When it loads: always, only with rows, or only for an ID filter."""
    variants: frozenset[StrEnum] | None = None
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
    under: SpecKey | None
    """The variant or reply form whose filter spec holds it; None for the only spec."""


@dataclass(frozen=True, kw_only=True)
class ReadDecl:
    """A read's output entity, kind and columns, its filters and its VCO calls."""

    kind: Kind
    """The kind of every frame the read returns."""
    outputs: Mapping[Variant, Output]
    """The output per variant; the key None when the read has one."""
    calls: Calls
    """The VCO calls the read makes, besides its lookups."""
    variants_by: ByValue | ByPresence | None = None
    """The argument that picks the variant; None when the read has one output."""
    picked_by: Mapping[str, tuple[Col, ...]] = field(default_factory=dict)
    """Each list argument that picks a subset of the columns, and the columns."""
    filters: ReadFilters = None
    """The spec of ``filters``, per variant or reply form when they differ."""
    lookups: tuple[Lookup, ...] = ()
    """The name lookups the read loads."""

    def __post_init__(self) -> None:
        """Refuse variants that do not match the outputs, and undeclared columns."""
        keys = set(self.outputs)
        match self.variants_by:
            case None:
                expected = {None}
            case ByPresence():
                expected = set(Presence)
            case ByValue(when_none=when_none):
                expected = keys - {None}
                if when_none is not None and when_none not in keys:
                    raise ValueError(f"when_none {when_none!r} is not a variant")
        if keys != expected:
            raise ValueError(
                f"variants {sorted(map(str, keys))} do not fit variants_by"
            )
        names = {c.name for output in self.outputs.values() for c in output.columns}
        for argument, columns in self.picked_by.items():
            stray = sorted({c.name for c in columns} - names)
            if stray:
                raise ValueError(f"{argument} picks undeclared columns {stray}")
        for lookup in self.lookups:
            if lookup.variants is not None and not lookup.variants <= keys:
                raise ValueError(f"lookup {lookup.names} names an unknown variant")

    def variant(self, arguments: Mapping[str, object]) -> Variant:
        """The variant the read's bound *arguments* pick."""
        match self.variants_by:
            case None:
                return None
            case ByPresence(argument=name):
                return Presence.ABSENT if arguments[name] is None else Presence.GIVEN
            case ByValue(argument=name, when_none=when_none):
                value = arguments[name]
                if value is None:
                    return when_none
                found = next((k for k in self.outputs if k == value), None)
                if found is None:
                    raise FrameDeclarationError(f"{name}={value!r} is not a variant")
                return found


class FrameDeclarationError(Exception):
    """A frame a read returned differs from the read's declaration."""


def _check_frame(decl: ReadDecl, frame: Frame, arguments: Mapping[str, object]) -> None:
    """Raise ``FrameDeclarationError`` unless *frame* fits *decl* for *arguments*."""
    meta = frame.meta
    if meta is None:
        raise FrameDeclarationError("the frame has no metadata")
    output = decl.outputs[decl.variant(arguments)]
    problems: list[str] = []
    if meta.kind != decl.kind:
        problems.append(f"kind {meta.kind}, declared {decl.kind}")
    if meta.entity != output.entity:
        problems.append(f"entity {meta.entity}, declared {output.entity}")
    declared = {c.name: c.meta.refers_to for c in output.columns}
    for column in meta.columns:
        if column.name not in declared:
            problems.append(f"column {column.name} is not declared")
        elif column.refers_to != declared[column.name]:
            problems.append(
                f"column {column.name} refers to {column.refers_to}, "
                f"declared {declared[column.name]}"
            )
    if problems:
        raise FrameDeclarationError("; ".join(problems))


_DECLARED: Final[dict[object, ReadDecl]] = {}


def declared[**P](
    decl: ReadDecl,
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


def declaration_of(method: object) -> ReadDecl | None:
    """The declaration of the read *method*; None when it is not declared."""
    return _DECLARED.get(method)


def _in_applied(
    where: Server | Param | Client, *, takes_in: bool, server_in: bool
) -> InApplied:
    if not takes_in:
        return "refused"
    match where:
        case Param():
            return "vco" if "in" in PARAM_OPS else "pyvelo"
        case Server():
            return "vco" if server_in else "pyvelo"
        case Client():
            return "pyvelo"


def _spec_filters(
    spec: FilterFields, refers: Mapping[str, FrameEntity], under: SpecKey | None
) -> list[EntityFilter]:
    found: list[EntityFilter] = []
    for spec_field in spec.fields:
        entity = refers.get(spec_field.name)
        if entity is None:
            continue
        server_ops = spec_field.server_ops
        applied = _in_applied(
            spec_field.where,
            takes_in="in" in spec_field.effective_ops,
            server_in=server_ops is None or "in" in server_ops,
        )
        found.append(EntityFilter(spec_field.name, entity, applied, under))
    return found


def _refers(columns: Iterable[Col]) -> dict[str, FrameEntity]:
    return {c.name: c.meta.refers_to for c in columns if c.meta.refers_to is not None}


_SHARED_REFERS: Final = _refers(SHARED_COLUMNS)


def _output_refers(outputs: Iterable[Output]) -> dict[str, FrameEntity]:
    return _SHARED_REFERS | _refers(c for output in outputs for c in output.columns)


def entity_filters(decl: ReadDecl) -> tuple[EntityFilter, ...]:
    """The filter fields of *decl* named as an ID or label column, the read's own first.

    A field no column of the read names, such as ``edge_id`` of the link insights
    overview, takes the entity of the shared ID and label column of its name.
    """
    filters = decl.filters
    every = _output_refers(decl.outputs.values())
    if filters is None:
        return ()
    if not isinstance(filters, Mapping):
        return tuple(_spec_filters(filters, every, None))
    found: list[EntityFilter] = []
    for key, spec in filters.items():
        output = decl.outputs.get(key) if isinstance(key, StrEnum) else None
        refers = every if output is None else _output_refers([output])
        found.extend(_spec_filters(spec, refers, key))
    return tuple(found)


def _one(output: Output) -> dict[Variant, Output]:
    return {None: output}


def _lookups_by_variant[V: StrEnum](
    table: Mapping[V, tuple[NameLookup, ...]], when: LookupWhen
) -> tuple[Lookup, ...]:
    variants: dict[NameLookup, set[V]] = {}
    for variant, names in table.items():
        for name in names:
            variants.setdefault(name, set()).add(variant)
    return tuple(
        Lookup(name, when, frozenset(found)) for name, found in variants.items()
    )


_EDGES_LINKS_WITH_ROWS: Final = (Lookup("edges_links", "with_rows"),)
_EDGES_LINKS_ON_ID_FILTER: Final = Lookup("edges_links", "id_filter")
_FLOW_MEASURES: Final = tuple(measure_columns(None))
_LINK_MEASURES: Final = tuple(link_measures(None, LinkMetric))
_INTERFACE_MEASURES: Final = tuple(interface_measures(None))
_PATH_METRICS: Final = list(SdwanPeerPathMetric)
_NNI_MEASURES: Final = tuple(nni_measures(None))

EDGE_FLOW_METRICS: Final = ReadDecl(
    kind="totals",
    variants_by=ByValue("group_by"),
    outputs={
        g: flow_output(group, EDGE_FLOW_PARENTS, _FLOW_MEASURES, series=False)
        for g, group in EDGE_GROUPS.items()
    },
    picked_by={"metrics": _FLOW_MEASURES},
    filters={
        FlowGroupBy.APP: GetEdgeAppMetrics.filterable,
        FlowGroupBy.SOURCE: GetEdgeDeviceMetrics.filterable,
        FlowGroupBy.CATEGORY: GetEdgeCategoryMetrics.filterable,
        **{g: dest_filterable(a) for g, a in DEST_ATTRIBUTE.items()},
        FlowGroupBy.SEGMENT: GetEdgeSegmentMetrics.filterable,
        FlowGroupBy.APP_LINK: GetEdgeAppLinkMetrics.filterable,
    },
    calls=Calls(
        (
            "metrics/getEdgeAppMetrics",
            "metrics/getEdgeDeviceMetrics",
            "metrics/getEdgeCategoryMetrics",
            "metrics/getEdgeDestMetrics",
            "metrics/getEdgeSegmentMetrics",
            "metrics/getEdgeAppLinkMetrics",
        ),
        "one",
    ),
    lookups=_lookups_by_variant(FLOW_NAMES, "always"),
)

EDGE_FLOW_SERIES: Final = ReadDecl(
    kind="series",
    variants_by=ByValue("group_by"),
    outputs={
        g: flow_output(group, EDGE_FLOW_PARENTS, _FLOW_MEASURES, series=True)
        for g, group in EDGE_SERIES_GROUPS.items()
    },
    picked_by={"metrics": _FLOW_MEASURES},
    filters={
        FlowGroupBy.APP: GetEdgeAppSeries.filterable,
        FlowGroupBy.SOURCE: GetEdgeDeviceSeries.filterable,
        FlowGroupBy.CATEGORY: GetEdgeCategorySeries.filterable,
        **{g: dest_filterable(a) for g, a in DEST_ATTRIBUTE.items()},
        FlowGroupBy.SEGMENT: GetEdgeSegmentSeries.filterable,
        FlowGroupBy.APP_LINK: GetEdgeAppLinkSeries.filterable,
    },
    calls=Calls(
        (
            "metrics/getEdgeAppSeries",
            "metrics/getEdgeDeviceSeries",
            "metrics/getEdgeCategorySeries",
            "metrics/getEdgeDestSeries",
            "metrics/getEdgeSegmentSeries",
            "metrics/getEdgeAppLinkSeries",
        ),
        "one",
    ),
    lookups=_lookups_by_variant(FLOW_NAMES, "always"),
)

ENTERPRISE_FLOW_METRICS: Final = ReadDecl(
    kind="totals",
    variants_by=ByValue("view_by"),
    outputs={
        v: flow_output(group, ENTERPRISE_FLOW_PARENTS, _FLOW_MEASURES, series=False)
        for v, group in ENTERPRISE_GROUPS.items()
    },
    picked_by={"metrics": _FLOW_MEASURES},
    filters=GetEnterpriseFlowMetrics.filterable,
    calls=Calls(("metrics/getEnterpriseFlowMetrics",), "one"),
    lookups=(
        *_lookups_by_variant(ENTERPRISE_NAMES, "always"),
        _EDGES_LINKS_ON_ID_FILTER,
    ),
)

EDGE_LINK_METRICS: Final = ReadDecl(
    kind="totals",
    outputs=_one(edge_link_totals(_LINK_MEASURES)),
    picked_by={"metrics": _LINK_MEASURES},
    calls=Calls(("metrics/getEdgeLinkMetrics",), "one"),
    lookups=_EDGES_LINKS_WITH_ROWS,
)

EDGE_LINK_SERIES: Final = ReadDecl(
    kind="series",
    outputs=_one(edge_link_series(_LINK_MEASURES)),
    picked_by={"metrics": _LINK_MEASURES},
    calls=Calls(("metrics/getEdgeLinkSeries",), "one"),
    lookups=_EDGES_LINKS_WITH_ROWS,
)

_AGGREGATE_MEASURES: Final = tuple(link_measures(None, AggregateEdgeLinkMetric))

AGGREGATE_LINK_METRICS: Final = ReadDecl(
    kind="totals",
    outputs=_one(aggregate_link(_AGGREGATE_MEASURES)),
    picked_by={"metrics": _AGGREGATE_MEASURES},
    calls=Calls(("monitoring/getAggregateEdgeLinkMetrics",), "one"),
)

EDGE_INTERFACE_METRICS: Final = ReadDecl(
    kind="totals",
    outputs=_one(interface_totals(_INTERFACE_MEASURES)),
    picked_by={"metrics": _INTERFACE_MEASURES},
    calls=Calls(("metrics/getEdgeNetworkInterfaceMetrics",), "one"),
    lookups=_EDGES_LINKS_WITH_ROWS,
)

EDGE_INTERFACE_SERIES: Final = ReadDecl(
    kind="series",
    outputs=_one(interface_series(_INTERFACE_MEASURES)),
    picked_by={"metrics": _INTERFACE_MEASURES},
    calls=Calls(("metrics/getEdgeNetworkInterfaceSeries",), "one"),
    lookups=_EDGES_LINKS_WITH_ROWS,
)

_PATH_MEASURES: Final = tuple(path_measures(_PATH_METRICS))

EDGE_PATH_METRICS: Final = ReadDecl(
    kind="totals",
    outputs=_one(path_totals(_PATH_MEASURES)),
    picked_by={"metrics": _PATH_MEASURES},
    calls=Calls(("metrics/getEdgeSDWANPeerPathMetrics",), "one"),
    lookups=_EDGES_LINKS_WITH_ROWS,
)

EDGE_PATH_SERIES: Final = ReadDecl(
    kind="series",
    variants_by=ByValue("view_by", when_none=PathSeriesViewBy.PATH),
    outputs={
        view: path_series(
            path_measures(_PATH_METRICS, peer=view == PathSeriesViewBy.PEER), view
        )
        for view in PathSeriesViewBy
    },
    picked_by={"metrics": _PATH_MEASURES},
    calls=Calls(("metrics/getEdgeSDWANPeerPathSeries",), "one"),
    lookups=_EDGES_LINKS_WITH_ROWS,
)


def _nsd_output(presence: Presence) -> Output:
    edge = presence is Presence.GIVEN
    return nsd_series(nsd_measures(nsd_metrics(None, edge=edge)), edge=edge)


NSD_TUNNEL_METRICS: Final = ReadDecl(
    kind="series",
    variants_by=ByPresence("edge_id"),
    outputs={presence: _nsd_output(presence) for presence in Presence},
    picked_by={"metrics": tuple(nsd_measures(nsd_metrics(None, edge=False)))},
    calls=Calls(("metrics/getNSDTunnelStats", "metrics/getNSDEdgeTunnelStats"), "one"),
    lookups=(Lookup("edges_links", "with_rows", frozenset({Presence.GIVEN})),),
)

EDGE_FIREWALL_METRICS: Final = ReadDecl(
    kind="totals",
    variants_by=ByValue("type_"),
    outputs={t: FIREWALL_OUTPUTS[EnterpriseFirewallType(t)] for t in FirewallType},
    filters={
        FirewallType.IDPS: GetEdgeFirewallIdpsMetrics.filterable,
        FirewallType.MALICIOUS_IP: GetEdgeFirewallMaliciousIpMetrics.filterable,
        FirewallType.URL_CATEGORY: GetEdgeFirewallUrlCategoryMetrics.filterable,
        FirewallType.URL_REPUTATION: GetEdgeFirewallUrlReputationMetrics.filterable,
    },
    calls=Calls(
        (
            "metrics/getEdgeFirewallIdpsMetrics",
            "metrics/getEdgeFirewallMaliciousIpMetrics",
            "metrics/getEdgeFirewallUrlCategoryMetrics",
            "metrics/getEdgeFirewallUrlReputationMetrics",
        ),
        "one",
    ),
)

EDGE_FIREWALL_SERIES: Final = ReadDecl(
    kind="series",
    outputs=_one(IDPS_SERIES),
    calls=Calls(("metrics/getEdgeFirewallIdpsSeries",), "one"),
)


def _enterprise_firewall_output(type_: EnterpriseFirewallType) -> Output:
    takes_with = type_ in ENTERPRISE_TAKES["with_"]
    return with_output(
        FIREWALL_OUTPUTS[type_], list(WITH_COLUMNS) if takes_with else None
    )


ENTERPRISE_FIREWALL_METRICS: Final = ReadDecl(
    kind="totals",
    variants_by=ByValue("type_"),
    outputs={t: _enterprise_firewall_output(t) for t in EnterpriseFirewallType},
    picked_by={"with_": tuple(WITH_COLUMNS.values())},
    filters={
        EnterpriseFirewallType.IDPS: GetEnterpriseFirewallIdpsMetrics.filterable,
        EnterpriseFirewallType.EDGE_SUMMARY: (
            GetEnterpriseFirewallEdgeSummaryMetrics.filterable
        ),
        EnterpriseFirewallType.MALICIOUS_IP: (
            GetEnterpriseFirewallMaliciousIpMetrics.filterable
        ),
        EnterpriseFirewallType.URL_CATEGORY: (
            GetEnterpriseFirewallUrlCategoryMetrics.filterable
        ),
        EnterpriseFirewallType.URL_REPUTATION: (
            GetEnterpriseFirewallUrlReputationMetrics.filterable
        ),
    },
    calls=Calls(
        (
            "metrics/getEnterpriseFirewallIdpsMetrics",
            "metrics/getEnterpriseFirewallEdgeCountMetrics",
            "metrics/getEnterpriseFirewallEdgeSummaryMetrics",
            "metrics/getEnterpriseFirewallMaliciousIpMetrics",
            "metrics/getEnterpriseFirewallUrlCategoryMetrics",
            "metrics/getEnterpriseFirewallUrlReputationMetrics",
        ),
        "one",
    ),
    lookups=(
        Lookup(
            "edges_links",
            "id_filter",
            frozenset(
                {EnterpriseFirewallType.IDPS, EnterpriseFirewallType.URL_CATEGORY}
            ),
        ),
    ),
)

_EDGE_HEALTH_TOTALS: Final = tuple(health_totals_measures(list(StatusMetric)))
_EDGE_HEALTH_SAMPLES: Final = tuple(health_series_measures(list(StatusMetric)))
_GATEWAY_HEALTH_TOTALS: Final = tuple(health_totals_measures(list(GatewayStatusMetric)))
_GATEWAY_HEALTH_SAMPLES: Final = tuple(
    health_series_measures(list(GatewayStatusMetric))
)

EDGE_HEALTH_METRICS: Final = ReadDecl(
    kind="totals",
    outputs=_one(health_totals(EDGE_HEALTH, _EDGE_HEALTH_TOTALS)),
    picked_by={"metrics": _EDGE_HEALTH_TOTALS},
    calls=Calls(("metrics/getEdgeStatusMetrics",), "one"),
    lookups=(Lookup("edges_links", "always"),),
)

EDGE_HEALTH_SERIES: Final = ReadDecl(
    kind="series",
    outputs=_one(health_series(EDGE_HEALTH, _EDGE_HEALTH_SAMPLES)),
    picked_by={"metrics": _EDGE_HEALTH_SAMPLES},
    calls=Calls(("metrics/getEdgeStatusSeries",), "one"),
    lookups=_EDGES_LINKS_WITH_ROWS,
)

GATEWAY_HEALTH_METRICS: Final = ReadDecl(
    kind="totals",
    outputs=_one(health_totals(GATEWAY_HEALTH, _GATEWAY_HEALTH_TOTALS)),
    picked_by={"metrics": _GATEWAY_HEALTH_TOTALS},
    calls=Calls(("metrics/getGatewayStatusMetrics",), "one"),
)

GATEWAY_HEALTH_SERIES: Final = ReadDecl(
    kind="series",
    outputs=_one(health_series(GATEWAY_HEALTH, _GATEWAY_HEALTH_SAMPLES)),
    picked_by={"metrics": _GATEWAY_HEALTH_SAMPLES},
    calls=Calls(("metrics/getGatewayStatusSeries",), "one"),
)

EDGE_QOE_SERIES: Final = ReadDecl(
    kind="series",
    outputs=_one(QOE_SERIES),
    calls=Calls(("linkQualityEvent/getLinkQualityEvents",), "one"),
    lookups=_EDGES_LINKS_WITH_ROWS,
)

_SEGMENTS_WITH_ROWS: Final = (Lookup("segments", "with_rows"),)

NNI_METRICS: Final = ReadDecl(
    kind="totals",
    outputs=_one(nni_totals(_NNI_MEASURES)),
    picked_by={"metrics": _NNI_MEASURES},
    calls=Calls(("monitoring/getEnterpriseNniMetrics",), "one"),
    lookups=_SEGMENTS_WITH_ROWS,
)

NNI_SERIES: Final = ReadDecl(
    kind="series",
    outputs=_one(nni_series(_NNI_MEASURES)),
    picked_by={"metrics": _NNI_MEASURES},
    calls=Calls(("monitoring/getEnterpriseNniSeries",), "one"),
    lookups=_SEGMENTS_WITH_ROWS,
)

COLLECT_EVENTS: Final = ReadDecl(
    kind="events",
    outputs=_one(EVENTS),
    filters=GetEnterpriseEvents.filterable,
    calls=Calls(("event/getEnterpriseEventsList",), "per_page"),
)

COLLECT_FIREWALL_LOGS: Final = ReadDecl(
    kind="firewall_log",
    outputs=_one(FIREWALL_LOG),
    filters={form: firewall_log_spec(form) for form in get_args(ReplyForm.__value__)},
    calls=Calls(
        ("enterprise/getEnterprise", f"search/{FIREWALL_LOG_RESOURCE}"), "per_page"
    ),
)

COLLECT_EDGES: Final = ReadDecl(
    kind="snapshot",
    outputs=_one(EDGES),
    filters=GetEnterpriseEdges.filterable,
    calls=Calls(("enterprise/getEnterpriseEdges",), "per_page"),
)

COLLECT_LINKS: Final = ReadDecl(
    kind="snapshot",
    outputs=_one(LINKS),
    filters=EDGE_LINK_FILTERS,
    calls=Calls(("enterprise/getEnterpriseEdges",), "per_page"),
)

LINK_INSIGHTS_OVERVIEW: Final = ReadDecl(
    kind="totals",
    outputs=_one(OVERVIEW),
    filters=GetLinkInsightsOverview.filterable,
    calls=Calls(("monitoring/getLinkInsightsOverviewInfo",), "one"),
    lookups=(_EDGES_LINKS_ON_ID_FILTER,),
)

_INSIGHTS_LOOKUPS: Final = (
    Lookup("edges_links", "always", RESOLVED_VIEWS),
    _EDGES_LINKS_ON_ID_FILTER,
)

LINK_DEGRADATION_SUMMARY: Final = ReadDecl(
    kind="totals",
    variants_by=ByValue("view_by"),
    outputs={view: degradation_summary(view) for view in DegradationViewBy},
    picked_by={"with_": DEGRADATION_MEASURES},
    filters=GetLinkDegradationSummary.filterable,
    calls=Calls(("monitoring/getLinkDegradationSummary",), "one"),
    lookups=_INSIGHTS_LOOKUPS,
)

LINK_FLAP_SUMMARY: Final = ReadDecl(
    kind="totals",
    variants_by=ByValue("view_by"),
    outputs={view: flap_summary(view) for view in DegradationViewBy},
    filters=GetLinkFlapSummary.filterable,
    calls=Calls(("monitoring/getLinkFlapSummary",), "one"),
    lookups=_INSIGHTS_LOOKUPS,
)

LINK_DEGRADATION_SERIES: Final = ReadDecl(
    kind="series",
    variants_by=ByValue("view_by"),
    outputs={
        view: bucket_series(degradation_summary(view)) for view in DegradationViewBy
    },
    picked_by={"with_": DEGRADATION_MEASURES},
    filters=GetLinkDegradationSummary.filterable,
    calls=Calls(("monitoring/getLinkDegradationSummary",), "per_bucket"),
    lookups=_INSIGHTS_LOOKUPS,
)

LINK_FLAP_SERIES: Final = ReadDecl(
    kind="series",
    variants_by=ByValue("view_by"),
    outputs={view: bucket_series(flap_summary(view)) for view in DegradationViewBy},
    filters=GetLinkFlapSummary.filterable,
    calls=Calls(("monitoring/getLinkFlapSummary",), "per_bucket"),
    lookups=_INSIGHTS_LOOKUPS,
)

COLLECT_LINK_DEGRADATION_DETAILS: Final = ReadDecl(
    kind="totals",
    outputs=_one(DETAILS),
    filters=GetLinkDegradationDetails.filterable,
    calls=Calls(("monitoring/getLinkDegradationDetails",), "per_page"),
    lookups=(Lookup("edges_links", "always"),),
)
