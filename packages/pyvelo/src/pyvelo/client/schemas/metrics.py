"""The requests and results of the ``metrics/`` methods.

Edge link, path, application, device, destination, category, segment, OS and
interface metrics and their series; aggregate Edge link metrics; flow visibility;
firewall IDPS, malicious IP and URL metrics; Edge and Gateway status; and NSD tunnel
stats.
"""

import uuid
from enum import StrEnum
from typing import Annotated, Any, ClassVar, Final, Literal

from pydantic import (
    MISSING,
    BeforeValidator,
    Discriminator,
    Field,
    PlainSerializer,
    Tag,
    field_validator,
    model_validator,
)
from pydantic.json_schema import SkipJsonSchema

from pyvelo.client.enums.configuration import AddressType
from pyvelo.client.enums.edge import (
    EdgeState,
    HaRole,
    InterfaceState,
    LinkBackupState,
    LinkEffectiveState,
    LinkMode,
    LinkNetworkSide,
    LinkNetworkType,
    LinkServiceState,
    LinkState,
    LinkVpnState,
)
from pyvelo.client.enums.metrics import (
    AggregateEdgeLinkMetric,
    AppLinkMetric,
    AppMetric,
    AutoDualMode,
    BasicMetricViewBy,
    CategoryMetric,
    DestAttribute,
    DestMetric,
    DeviceMetric,
    EdgeTransportGroup,
    EnterpriseFirewallEdgeSummaryMetric,
    EnterpriseFirewallEdgeSummarySortMetric,
    EnterpriseFirewallIdpsMetric,
    EnterpriseFirewallIdpsViewBy,
    EnterpriseFirewallIdpsWith,
    EnterpriseFirewallMaliciousIpViewBy,
    EnterpriseFirewallMetricsWith,
    EnterpriseFirewallUrlCategoryViewBy,
    EnterpriseFirewallUrlReputationViewBy,
    FilterFieldOperator,
    FirewallFilterField,
    FirewallIdpsMetric,
    FirewallIdpsSeriesViewBy,
    FirewallIdpsViewBy,
    FirewallMaliciousIpMetric,
    FirewallMaliciousIpViewBy,
    FirewallUrlCategoryMetric,
    FirewallUrlCategoryViewBy,
    FirewallUrlReputationMetric,
    FirewallUrlReputationViewBy,
    FlowFilterField,
    FlowVisibilityFilterField,
    FlowVisibilityMetric,
    FlowVisibilitySortMetric,
    GatewayStatusMetric,
    LinkMetric,
    NetworkInterfaceMetric,
    NsdTunnelStatsMetric,
    OsMetric,
    PathSeriesViewBy,
    PathStatus,
    SdwanPeerPathMetric,
    SegmentMetric,
    StatusMetric,
)
from pyvelo.client.filters.request import FilterableRequest
from pyvelo.client.filters.spec import Field as FilterField
from pyvelo.client.filters.spec import FilterSpec, QuickSearch
from pyvelo.client.filters.wire import FLAT_OPS, FlatWire, SortItem
from pyvelo.client.schemas.firewall_filter_spec import (
    EDGE_SUMMARY_DEFAULT_RANK,
    EDGE_SUMMARY_RANKS,
    ENTERPRISE_URL_CATEGORY_FIELDS,
    FIREWALL_DEFAULT_RANK,
    IDPS_FIELDS,
    IDPS_RANKS,
    MALICIOUS_IP_RANKS,
    URL_CATEGORY_FIELDS,
    URL_CATEGORY_RANKS,
    URL_REPUTATION_RANKS,
)
from pyvelo.client.schemas.flow_filter_spec import (
    APP_CATEGORY_ID,
    APP_ID,
    DEFAULT_RANK,
    ENTERPRISE_FLOW_FIELDS,
    LINK_ID,
    RANKS,
    SEGMENT_ID,
    VISIBILITY_FIELDS,
    dest_flow_fields,
    edge_flow_fields,
)
from pyvelo.client.schemas.monitoring import (
    GetEnterpriseEdgeLinkStatus,
    GetEnterpriseEdgeLinkStatusResultItem,
    MetricSummary,
)
from pyvelo.core import (
    Alias,
    ApiInterval,
    OptionalEnterpriseId,
    VcoModel,
    VcoRequest,
    VcoTimestamp,
)
from pyvelo.core.envelopes import PaginatedVcoModel
from pyvelo.core.fields import Resolvable
from pyvelo.core.filters import Scalar, SortKey
from pyvelo.core.identity import EdgeIdentity, GatewayIdentity, LinkIdentity


class LinkPair(VcoRequest):
    src_link_logical_id: uuid.UUID
    dest_link_logical_id: uuid.UUID | None = None

    @field_validator("dest_link_logical_id", mode="before")
    @classmethod
    def _empty_str_to_none(cls, v: Any) -> Any:
        if v == "":
            return None
        return v


class GetEdgeSdwanPeerPathMetrics(VcoRequest):
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    enterprise_id: OptionalEnterpriseId = MISSING
    peer_logical_id: Annotated[
        uuid.UUID, Resolvable(EdgeIdentity, lambda i: i.logical_id)
    ] = Field(description="SDWAN peer logical ID (UUID)")
    interval: ApiInterval
    metrics: list[SdwanPeerPathMetric]


class GetEdgeSdwanPeerPathSeries(VcoRequest):
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    enterprise_id: OptionalEnterpriseId = MISSING
    peer_logical_id: Annotated[
        uuid.UUID, Resolvable(EdgeIdentity, lambda i: i.logical_id)
    ] = Field(description="SDWAN peer logical ID (UUID)")
    paths: list[LinkPair] = Field(description="Link pairs for peer path queries")
    interval: ApiInterval
    metrics: list[SdwanPeerPathMetric]
    view_by: PathSeriesViewBy = Field(description="Dimension to group results by")
    max_samples: int | MISSING = MISSING


class SdwanEdgePeerPathLink(VcoModel):
    link_logical_id: uuid.UUID | None | MISSING = MISSING
    link_name: str | None | MISSING = MISSING
    device_logical_id: uuid.UUID | None | MISSING = MISSING
    device_name: str | None | MISSING = MISSING
    interface_name: str | None | MISSING = MISSING
    network_type: str | None | MISSING = MISSING
    should_omit_standby: bool | MISSING = MISSING


class SdwanEdgePeerPathPair(VcoModel):
    source: SdwanEdgePeerPathLink
    destination: SdwanEdgePeerPathLink


class SdwanEdgePeerPathMetricsItem(SdwanEdgePeerPathPair):
    status: PathStatus
    path_type: AddressType | MISSING = MISSING
    ip_preference: AddressType
    metrics: dict[SdwanPeerPathMetric, float]


class PathTimeSeries(VcoModel):
    data: list[float | None]
    avg: float | None | MISSING = MISSING
    min_: Annotated[float | None | MISSING, Alias("min")] = MISSING
    max_: Annotated[float | None | MISSING, Alias("max")] = MISSING
    metric: SdwanPeerPathMetric
    start_time: VcoTimestamp
    tick_interval: float
    total: float | None | MISSING = MISSING


class SdwanEdgePeerPathSeriesItem(SdwanEdgePeerPathPair):
    time_series: list[PathTimeSeries]


# Enterprise Flow Metrics types and models


type FlowValue = str | int | float
type TextId = Annotated[int, PlainSerializer(str, return_type=str)]


class EdgeFlowFilter(VcoRequest):
    """One condition of an edge's flow read; its values always travel as a list."""

    field: FlowFilterField
    op: FilterFieldOperator
    values: list[FlowValue]


class OneValueFilter[F: StrEnum](VcoRequest):
    """One condition of a read that takes one value each, its field one of *F*."""

    field: F
    op: FilterFieldOperator
    value: FlowValue


EnterpriseFlowFilter = OneValueFilter[FlowFilterField]
FirewallFilter = OneValueFilter[FirewallFilterField]


def _edge_leaf(field: str, op: str, values: Scalar | list[Scalar]) -> EdgeFlowFilter:
    return EdgeFlowFilter.model_validate({"field": field, "op": op, "values": values})


def _one_value_wire[F: StrEnum](
    model: type[OneValueFilter[F]],
) -> FlatWire[OneValueFilter[F], list[OneValueFilter[F]]]:
    def leaf(field: str, op: str, value: Scalar | list[Scalar]) -> OneValueFilter[F]:
        return model.model_validate({"field": field, "op": op, "value": value})

    return FlatWire(FLAT_OPS, leaf, list, values="each")


EDGE_FLOW_WIRE: Final = FlatWire(
    FLAT_OPS,
    _edge_leaf,
    list[EdgeFlowFilter],
    first_value_only=frozenset({"client"}),
)
ENTERPRISE_FLOW_WIRE: Final = _one_value_wire(EnterpriseFlowFilter)
FIREWALL_WIRE: Final = _one_value_wire(FirewallFilter)


def _firewall(
    fields: tuple[FilterField, ...],
    ranks: dict[str, str],
    *,
    default_sort: tuple[SortKey, ...] = FIREWALL_DEFAULT_RANK,
) -> FilterSpec[list[FirewallFilter]]:
    return FilterSpec(
        fields, FIREWALL_WIRE, ranked=True, ranks=ranks, default_sort=default_sort
    )


def _ranked(fields: tuple[FilterField, ...]) -> FilterSpec[list[EdgeFlowFilter]]:
    return FilterSpec(
        fields, EDGE_FLOW_WIRE, ranked=True, ranks=RANKS, default_sort=DEFAULT_RANK
    )


_DEST_FILTERABLE_NONE: Final = _ranked(dest_flow_fields(None))
_DEST_FILTERABLE: Final[dict[DestAttribute, FilterSpec[list[EdgeFlowFilter]]]] = {
    attribute: _ranked(dest_flow_fields(attribute)) for attribute in DestAttribute
}


def dest_filterable(
    attribute: DestAttribute | MISSING,
) -> FilterSpec[list[EdgeFlowFilter]]:
    """The spec of a destination read, its grouping *attribute* sent as a selector."""
    if attribute is MISSING:
        return _DEST_FILTERABLE_NONE
    return _DEST_FILTERABLE[attribute]


class GetEnterpriseFlowMetrics(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[EnterpriseFlowFilter]]] = FilterSpec(
        ENTERPRISE_FLOW_FIELDS,
        ENTERPRISE_FLOW_WIRE,
        ranked=True,
        ranks=RANKS,
        default_sort=DEFAULT_RANK,
    )
    enterprise_id: OptionalEnterpriseId = MISSING
    interval: ApiInterval
    view_by: BasicMetricViewBy
    metrics: list[DestMetric] | MISSING = MISSING
    sort: DestMetric | MISSING = Field(default=MISSING, init=False)
    filters: list[EnterpriseFlowFilter] | MISSING = Field(default=MISSING, init=False)
    limit: int | MISSING = MISSING
    exclude_edge_hubs: bool | MISSING = MISSING


class EdgeAppMetrics(VcoModel):
    application: int | MISSING = MISSING
    name: int | str
    category: int | MISSING = MISSING
    category_name: str | MISSING = MISSING
    dest_fqdn: str | MISSING = MISSING
    link_id: Annotated[int | MISSING, Resolvable(LinkIdentity, lambda i: i.id)] = (
        MISSING
    )
    packets_rx: int
    packets_tx: int
    total_packets: int
    bytes_rx: int
    bytes_tx: int
    flow_count: int | MISSING = MISSING
    total_bytes: int
    service_groups: list[EdgeTransportGroup] | MISSING = MISSING


class EnterpriseAppOtherMetrics(VcoModel):
    application: int
    name: int | str
    category: int | MISSING = MISSING
    category_name: str | MISSING = MISSING
    link_id: Annotated[int | MISSING, Resolvable(LinkIdentity, lambda i: i.id)] = (
        MISSING
    )
    packets_rx: int
    packets_tx: int
    total_packets: int
    bytes_rx: int
    bytes_tx: int
    flow_count: int | MISSING = MISSING
    total_bytes: int


class EnterpriseFlowMetricsItem(VcoModel):
    application: int | MISSING = MISSING
    name: int | str
    category: int | MISSING = MISSING
    category_name: str | MISSING = MISSING
    source_ip: str | MISSING = MISSING
    source_mac: str | MISSING = MISSING
    dest_ip: str | MISSING = MISSING
    dest_domain: str | MISSING = MISSING
    dest_port: int | MISSING = MISSING
    dest_fqdn: Annotated[str | MISSING, Alias("destFQDN")] = MISSING
    link_logical_id: str | MISSING = MISSING
    segment_id: int | MISSING = MISSING
    link_id: Annotated[int | MISSING, Resolvable(LinkIdentity, lambda i: i.id)] = (
        MISSING
    )
    packets_rx: int | MISSING = MISSING
    packets_tx: int | MISSING = MISSING
    total_packets: int | MISSING = MISSING
    bytes_rx: int | MISSING = MISSING
    bytes_tx: int | MISSING = MISSING
    flow_count: int | MISSING = MISSING
    total_bytes: int | MISSING = MISSING
    service_groups: list[EdgeTransportGroup] | MISSING = MISSING
    edge_logical_id: Annotated[
        uuid.UUID | MISSING, Resolvable(EdgeIdentity, lambda i: i.logical_id)
    ] = MISSING
    count: int | MISSING = MISSING
    metrics: dict[str, int] | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge App Metrics request / response
# ---------------------------------------------------------------------------


class GetEdgeAppMetrics(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[EdgeFlowFilter]]] = _ranked(
        edge_flow_fields((APP_ID, "applications"))
    )
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    interval: ApiInterval
    resolve_application_names: bool | MISSING = MISSING
    limit: int | MISSING = MISSING
    sort: AppMetric | MISSING = Field(default=MISSING, init=False)
    metrics: list[AppMetric] | MISSING = MISSING
    applications: list[TextId] | MISSING = MISSING
    filters: list[EdgeFlowFilter] | MISSING = Field(default=MISSING, init=False)


class EdgeAppMetricsItem(VcoModel):
    name: int | str
    application: int | MISSING = MISSING
    category: int | MISSING = MISSING
    category_name: str | MISSING = MISSING
    packets_rx: int | MISSING = MISSING
    packets_tx: int | MISSING = MISSING
    total_packets: int | MISSING = MISSING
    bytes_rx: int | MISSING = MISSING
    bytes_tx: int | MISSING = MISSING
    total_bytes: int | MISSING = MISSING
    flow_count: int | MISSING = MISSING
    count: int | MISSING = MISSING
    metrics: dict[str, int] | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge Device Metrics request / response
# ---------------------------------------------------------------------------


class GetEdgeDeviceMetrics(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[EdgeFlowFilter]]] = _ranked(edge_flow_fields())
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    interval: ApiInterval
    resolve_application_names: bool | MISSING = MISSING
    limit: int | MISSING = MISSING
    sort: DeviceMetric | MISSING = Field(default=MISSING, init=False)
    metrics: list[DeviceMetric] | MISSING = MISSING
    devices: list[str] | MISSING = MISSING
    filters: list[EdgeFlowFilter] | MISSING = Field(default=MISSING, init=False)


def _utc_if_naive(value: object) -> object:
    if isinstance(value, str) and value[10:11] == " " and value[-1] not in "Zz":
        return f"{value.replace(' ', 'T', 1)}Z"
    return value


type _DeviceTimestamp = Annotated[VcoTimestamp, BeforeValidator(_utc_if_naive)]


class DeviceInfo(VcoModel):
    created: _DeviceTimestamp | MISSING = MISSING
    modified: _DeviceTimestamp | MISSING = MISSING
    last_contact: _DeviceTimestamp | MISSING = MISSING
    edge_id: int | MISSING = MISSING
    enterprise_id: int | MISSING = MISSING
    segment_id: int | MISSING = MISSING
    os: int | MISSING = MISSING
    edge_logical_id: str | MISSING = MISSING
    enterprise_logical_id: str | MISSING = MISSING
    logical_id: str | MISSING = MISSING
    host_name: str | MISSING = MISSING
    ip_address: str | MISSING = MISSING
    mac_address: str | MISSING = MISSING
    os_name: str | MISSING = MISSING
    os_version: str | MISSING = MISSING
    device_type: str | MISSING = MISSING
    device_model: str | MISSING = MISSING


class EdgeDeviceMetricsItem(VcoModel):
    name: str | MISSING = MISSING
    device_mac: str | MISSING = MISSING
    device_ip: str | MISSING = MISSING
    source_ip: str | MISSING = MISSING
    source_mac: str | MISSING = MISSING
    info: DeviceInfo | MISSING = MISSING
    edge_info: DeviceInfo | MISSING = MISSING
    packets_rx: int | MISSING = MISSING
    packets_tx: int | MISSING = MISSING
    total_packets: int | MISSING = MISSING
    bytes_rx: int | MISSING = MISSING
    bytes_tx: int | MISSING = MISSING
    total_bytes: int | MISSING = MISSING
    flow_count: int | MISSING = MISSING
    count: int | MISSING = MISSING
    metrics: dict[str, int] | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge Status Metrics request / response
# ---------------------------------------------------------------------------


class GetEdgeStatusMetrics(VcoRequest):
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    interval: ApiInterval
    metrics: list[StatusMetric] | MISSING = MISSING
    role: HaRole | MISSING = MISSING


class EdgeStatusMetricsResult(VcoModel):
    tunnel_count: MetricSummary | MISSING = MISSING
    cpu_pct: MetricSummary | MISSING = MISSING
    memory_pct: MetricSummary | MISSING = MISSING
    flow_count: MetricSummary | MISSING = MISSING
    handoff_queue_drops: MetricSummary | MISSING = MISSING
    tunnel_count_v6: MetricSummary | MISSING = MISSING
    cpu_core_temp: MetricSummary | MISSING = MISSING
    route_count: MetricSummary | MISSING = MISSING
    route_count_v6: MetricSummary | MISSING = MISSING
    nat_count: MetricSummary | MISSING = MISSING
    flow_util_pct: MetricSummary | MISSING = MISSING
    tunnel_util_pct: MetricSummary | MISSING = MISSING
    total: int | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge Health Stats (getEdgeStatusSeries with health data) request / response
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Edge Link Metrics request / response
# ---------------------------------------------------------------------------


class GetEdgeLinkMetrics(VcoRequest):
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: LinkMetric | MISSING = MISSING
    metrics: list[LinkMetric] | MISSING = MISSING
    links: list[int] | MISSING = MISSING


class EdgeLinkMetricsLink(VcoModel):
    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    created: VcoTimestamp | None | MISSING = MISSING
    edge_id: Annotated[
        int | None | MISSING, Resolvable(EdgeIdentity, lambda i: i.id)
    ] = MISSING
    logical_id: str | None | MISSING = MISSING
    internal_id: str | None | MISSING = MISSING
    interface: str | None | MISSING = MISSING
    mac_address: str | None | MISSING = MISSING
    ip_address: str | None | MISSING = MISSING
    ip_v6_address: str | None | MISSING = MISSING
    netmask: str | None | MISSING = MISSING
    network_side: LinkNetworkSide | None | MISSING = MISSING
    network_type: LinkNetworkType | None | MISSING = MISSING
    display_name: str | None | MISSING = MISSING
    isp: str | None | MISSING = MISSING
    org: str | None | MISSING = MISSING
    lat: float | None | MISSING = MISSING
    lon: float | None | MISSING = MISSING
    last_active: VcoTimestamp | None | MISSING = MISSING
    state: LinkState | None | MISSING = MISSING
    backup_state: LinkBackupState | None | MISSING = MISSING
    link_mode: LinkMode | None | MISSING = MISSING
    vpn_state: str | None | MISSING = MISSING
    last_event: VcoTimestamp | None | MISSING = MISSING
    last_event_state: LinkState | None | MISSING = MISSING
    alerts_enabled: int | None | MISSING = MISSING
    operator_alerts_enabled: int | None | MISSING = MISSING
    service_state: LinkServiceState | None | MISSING = MISSING
    modified: VcoTimestamp | None | MISSING = MISSING
    edge_to_edge_encryption: int | None | MISSING = MISSING
    effective_state: LinkEffectiveState | None | MISSING = MISSING


def _zero_to_none(v: object) -> object:
    # VCO bug: a null column comes back as 0
    return None if v == 0 and not isinstance(v, bool) else v


class EdgeLinkMetricsItem(VcoModel):
    link_id: Annotated[int | MISSING, Resolvable(LinkIdentity, lambda i: i.id)] = (
        MISSING
    )
    name: str | MISSING = MISSING
    link: EdgeLinkMetricsLink | MISSING = MISSING
    link_logical_id: str | MISSING = MISSING
    state: Annotated[LinkState | None | MISSING, BeforeValidator(_zero_to_none)] = (
        MISSING
    )
    uptime_pct: float | None | MISSING = MISSING
    seconds_up: int | None | MISSING = MISSING
    seconds_down: int | None | MISSING = MISSING
    seconds_unknown: int | None | MISSING = MISSING
    total_flaps: int | None | MISSING = MISSING
    current_state: LinkState | None | MISSING = MISSING
    current_state_since: VcoTimestamp | None | MISSING = MISSING
    count: int | MISSING = MISSING
    metrics: dict[str, float | None] | MISSING = MISSING

    bytes_rx: int | MISSING = MISSING
    bytes_tx: int | MISSING = MISSING
    total_bytes: int | MISSING = MISSING
    packets_rx: int | MISSING = MISSING
    packets_tx: int | MISSING = MISSING
    total_packets: int | MISSING = MISSING

    p1_bytes_rx: int | MISSING = MISSING
    p1_bytes_tx: int | MISSING = MISSING
    p1_packets_rx: int | MISSING = MISSING
    p1_packets_tx: int | MISSING = MISSING
    p2_bytes_rx: int | MISSING = MISSING
    p2_bytes_tx: int | MISSING = MISSING
    p2_packets_rx: int | MISSING = MISSING
    p2_packets_tx: int | MISSING = MISSING
    p3_bytes_rx: int | MISSING = MISSING
    p3_bytes_tx: int | MISSING = MISSING
    p3_packets_rx: int | MISSING = MISSING
    p3_packets_tx: int | MISSING = MISSING

    control_bytes_rx: int | MISSING = MISSING
    control_bytes_tx: int | MISSING = MISSING
    control_packets_rx: int | MISSING = MISSING
    control_packets_tx: int | MISSING = MISSING

    p1_encrypted_bytes_rx: int | MISSING = MISSING
    p1_encrypted_bytes_tx: int | MISSING = MISSING
    p1_encrypted_packets_rx: int | MISSING = MISSING
    p1_encrypted_packets_tx: int | MISSING = MISSING
    p2_encrypted_bytes_rx: int | MISSING = MISSING
    p2_encrypted_bytes_tx: int | MISSING = MISSING
    p2_encrypted_packets_rx: int | MISSING = MISSING
    p2_encrypted_packets_tx: int | MISSING = MISSING
    p3_encrypted_bytes_rx: int | MISSING = MISSING
    p3_encrypted_bytes_tx: int | MISSING = MISSING
    p3_encrypted_packets_rx: int | MISSING = MISSING
    p3_encrypted_packets_tx: int | MISSING = MISSING
    control_encrypted_bytes_rx: int | MISSING = MISSING
    control_encrypted_bytes_tx: int | MISSING = MISSING
    control_encrypted_packets_rx: int | MISSING = MISSING
    control_encrypted_packets_tx: int | MISSING = MISSING
    encrypted_bytes_rx: int | MISSING = MISSING
    encrypted_bytes_tx: int | MISSING = MISSING
    encrypted_packets_rx: int | MISSING = MISSING
    encrypted_packets_tx: int | MISSING = MISSING
    unencrypted_bytes_rx: int | MISSING = MISSING
    unencrypted_bytes_tx: int | MISSING = MISSING
    unencrypted_packets_rx: int | MISSING = MISSING
    unencrypted_packets_tx: int | MISSING = MISSING

    best_jitter_ms_rx: float | MISSING = MISSING
    best_jitter_ms_tx: float | MISSING = MISSING
    best_latency_ms_rx: float | MISSING = MISSING
    best_latency_ms_tx: float | MISSING = MISSING
    best_loss_pct_rx: float | MISSING = MISSING
    best_loss_pct_tx: float | MISSING = MISSING
    bps_of_best_path_rx: float | MISSING = MISSING
    bps_of_best_path_tx: float | MISSING = MISSING

    signal_strength: float | MISSING = MISSING
    score_tx: float | MISSING = MISSING
    score_rx: float | MISSING = MISSING
    auto_dual_mode: Annotated[str | None | MISSING, BeforeValidator(_zero_to_none)] = (
        MISSING
    )
    max_interval_bps_rx: float | MISSING = MISSING
    max_interval_bps_tx: float | MISSING = MISSING
    min_interval_bps_rx: float | MISSING = MISSING
    min_interval_bps_tx: float | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge Flow Visibility Metrics request / response
# ---------------------------------------------------------------------------


class FlowVisibilityFilter(VcoRequest):
    """One condition of the flow visibility read; a list value is a membership test."""

    field: FlowVisibilityFilterField
    operator: FilterFieldOperator
    value: FlowValue | list[FlowValue]


class FlowVisibilityFilters(VcoRequest):
    conditions: Annotated[list[FlowVisibilityFilter], Alias("and")]


class FlowVisibilitySortSpec(SortItem):
    attribute: FlowVisibilitySortMetric


def _visibility_leaf(
    field: str, op: str, value: Scalar | list[Scalar]
) -> FlowVisibilityFilter:
    return FlowVisibilityFilter.model_validate(
        {"field": field, "operator": op, "value": value}
    )


VISIBILITY_WIRE: Final = FlatWire(
    FLAT_OPS,
    _visibility_leaf,
    lambda leaves: FlowVisibilityFilters(conditions=leaves),
    values="one_or_list",
    first_value_only=frozenset({"isp", "businessRuleName", "firewallRuleName"}),
)


class FlowVisibilityItem(VcoModel):
    """One flow row from ``metrics/getEdgeFlowVisibilityMetrics``.

    VCO also appends a summary row (``name="other"`` with ``count``) to every
    page; ``get_edge_flow_visibility_metrics`` removes it.
    """

    application: int | str | None | MISSING = MISSING
    category: int | str | None | MISSING = MISSING
    source_ip: str | None | MISSING = MISSING
    host_name: str | None | MISSING = MISSING
    dest_ip: str | None | MISSING = MISSING
    dest_port: int | None | MISSING = MISSING
    transport: int | None | MISSING = MISSING
    dest_fqdn: Annotated[str | None | MISSING, Alias("destFQDN")] = MISSING
    dest_domain: str | None | MISSING = MISSING
    segment_id: int | None | MISSING = MISSING
    link_id: int | None | MISSING = MISSING
    link_name: str | None | MISSING = MISSING
    isp: str | None | MISSING = MISSING
    next_hop: str | None | MISSING = MISSING
    route: str | int | None | MISSING = MISSING
    start_time: VcoTimestamp | None | MISSING = MISSING
    end_time: VcoTimestamp | None | MISSING = MISSING
    business_rule_name: str | None | MISSING = MISSING
    firewall_rule_name: str | None | MISSING = MISSING
    bytes_received: int | None | MISSING = MISSING
    bytes_sent: int | None | MISSING = MISSING
    packets_received: int | None | MISSING = MISSING
    packets_sent: int | None | MISSING = MISSING
    bytes_rx: int | None | MISSING = MISSING
    bytes_tx: int | None | MISSING = MISSING
    total_bytes: int | None | MISSING = MISSING
    packets_rx: int | None | MISSING = MISSING
    packets_tx: int | None | MISSING = MISSING
    total_packets: int | None | MISSING = MISSING
    flow_count: int | None | MISSING = MISSING
    name: str | None | MISSING = MISSING
    count: int | None | MISSING = MISSING

    def is_summary_row(self) -> bool:
        return self.name == "other" and self.count not in (MISSING, None)


class GetEdgeFlowVisibilityMetrics(PaginatedVcoModel, FilterableRequest):
    max_page_size: ClassVar[int] = 60_000
    filterable: ClassVar[FilterSpec[FlowVisibilityFilters]] = FilterSpec(
        VISIBILITY_FIELDS,
        VISIBILITY_WIRE,
        item_type=FlowVisibilityItem,
        sort_item=FlowVisibilitySortSpec.of,
        ranks=RANKS,
        text_match_ignores_case=False,
        quick_search=QuickSearch(
            ("source_ip", "dest_ip", "dest_fqdn", "dest_domain"), "escape"
        ),
    )
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: FlowVisibilityMetric | MISSING = Field(default=MISSING, init=False)
    metrics: list[FlowVisibilityMetric] | MISSING = MISSING
    quick_search: SkipJsonSchema[str | MISSING] = Field(default=MISSING, init=False)
    filters: FlowVisibilityFilters | MISSING = Field(default=MISSING, init=False)
    sort_by: list[FlowVisibilitySortSpec] | MISSING = Field(default=MISSING, init=False)


# ---------------------------------------------------------------------------
# Edge Link Series request / response
# ---------------------------------------------------------------------------


class GetEdgeLinkSeries(VcoRequest):
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: LinkMetric | MISSING = MISSING
    metrics: list[LinkMetric] | MISSING = MISSING
    links: list[int] | MISSING = MISSING
    max_samples: int | MISSING = MISSING


class LinkNumericTimeSeries(VcoModel):
    data: list[float | None]
    metric: LinkMetric
    start_time: VcoTimestamp
    tick_interval: float
    min_: Annotated[float | None | MISSING, Alias("min")] = MISSING
    max_: Annotated[float | None | MISSING, Alias("max")] = MISSING
    total: float | None | MISSING = MISSING


class LinkStateTimeSeries(VcoModel):
    data: list[LinkState | None]
    metric: Literal["state"]
    start_time: VcoTimestamp
    tick_interval: float
    min_: Annotated[LinkState | None | MISSING, Alias("min")] = MISSING
    max_: Annotated[LinkState | None | MISSING, Alias("max")] = MISSING
    total: LinkState | None | MISSING = MISSING


class LinkAutoDualModeTimeSeries(VcoModel):
    data: list[AutoDualMode | None]
    metric: Literal[LinkMetric.AUTO_DUAL_MODE]
    start_time: VcoTimestamp
    tick_interval: float
    min_: Annotated[AutoDualMode | None | MISSING, Alias("min")] = MISSING
    max_: Annotated[AutoDualMode | None | MISSING, Alias("max")] = MISSING
    total: AutoDualMode | None | MISSING = MISSING


_STATE: Final = "state"


def _link_time_series_discriminator(v: Any) -> str:
    metric = v.get("metric", "") if isinstance(v, dict) else getattr(v, "metric", "")
    if metric == _STATE:
        return _STATE
    if metric == LinkMetric.AUTO_DUAL_MODE:
        return "auto_dual_mode"
    return "numeric"


type LinkTimeSeries = Annotated[
    Annotated[LinkNumericTimeSeries, Tag("numeric")]
    | Annotated[LinkStateTimeSeries, Tag(_STATE)]
    | Annotated[LinkAutoDualModeTimeSeries, Tag("auto_dual_mode")],
    Discriminator(_link_time_series_discriminator),
]


class EdgeLinkSeriesItem(VcoModel):
    link_id: Annotated[int | MISSING, Resolvable(LinkIdentity, lambda i: i.id)] = (
        MISSING
    )
    edge_id: Annotated[int | MISSING, Resolvable(EdgeIdentity, lambda i: i.id)] = (
        MISSING
    )
    name: str | MISSING = MISSING
    link: EdgeLinkMetricsLink | MISSING = MISSING
    series: list[LinkTimeSeries] | MISSING = MISSING

    @model_validator(mode="before")
    @classmethod
    def _drop_unsummed_series(cls, values: Any) -> Any:
        # the VCO's "other" item can hold unsummed series as strings
        if (
            isinstance(values, dict)
            and values.get("name") == "other"
            and any(not isinstance(s, dict) for s in values.get("series") or [])
        ):
            return {k: v for k, v in values.items() if k != "series"}
        return values


# ---------------------------------------------------------------------------
# Edge Status Series request / response
# ---------------------------------------------------------------------------


class GetEdgeStatusSeries(VcoRequest):
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    interval: ApiInterval
    metrics: list[StatusMetric] | MISSING = MISSING
    role: HaRole | MISSING = MISSING


class EdgeStatusSeriesPoint(VcoModel):
    """One point of an edge status series."""

    start_time: VcoTimestamp
    end_time: VcoTimestamp | MISSING = MISSING
    tunnel_count: float | None | MISSING = MISSING
    cpu_pct: float | None | MISSING = MISSING
    memory_pct: float | None | MISSING = MISSING
    flow_count: float | None | MISSING = MISSING
    handoff_queue_drops: float | None | MISSING = MISSING
    tunnel_count_v6: float | None | MISSING = MISSING
    cpu_core_temp: float | None | MISSING = MISSING
    route_count: float | None | MISSING = MISSING
    route_count_v6: float | None | MISSING = MISSING
    nat_count: float | None | MISSING = MISSING
    flow_util_pct: float | None | MISSING = MISSING
    tunnel_util_pct: float | None | MISSING = MISSING


class EdgeStatusSeriesResult(VcoModel):
    series: list[EdgeStatusSeriesPoint] | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge App Series request / response
# ---------------------------------------------------------------------------


class GetEdgeAppSeries(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[EdgeFlowFilter]]] = _ranked(
        edge_flow_fields((APP_ID, "applications"))
    )
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: AppMetric | MISSING = Field(default=MISSING, init=False)
    metrics: list[AppMetric] | MISSING = MISSING
    applications: list[TextId] | MISSING = MISSING
    max_samples: int | MISSING = MISSING
    resolve_application_names: bool | MISSING = MISSING
    filters: list[EdgeFlowFilter] | MISSING = Field(default=MISSING, init=False)


def _coerce_none_in_series(values: Any, default: str | float) -> Any:
    if not isinstance(values, dict):
        return values
    data = values.get("data")
    if data is not None:
        values["data"] = [default if v is None else v for v in data]
    for field in ("min", "max", "total"):
        if field in values and values[field] is None:
            values[field] = default
    return values


class AppTimeSeries(VcoModel):
    data: list[float]
    metric: AppMetric
    start_time: VcoTimestamp
    tick_interval: float
    min_: Annotated[float | MISSING, Alias("min")] = MISSING
    max_: Annotated[float | MISSING, Alias("max")] = MISSING
    total: float | MISSING = MISSING

    @model_validator(mode="before")
    @classmethod
    def _coerce_none(cls, values: Any) -> Any:
        return _coerce_none_in_series(values, float("nan"))


class EdgeAppSeriesItem(VcoModel):
    name: int | str | MISSING = MISSING
    application: int | MISSING = MISSING
    series: list[AppTimeSeries] | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge Category Metrics request / response
# ---------------------------------------------------------------------------


class GetEdgeCategoryMetrics(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[EdgeFlowFilter]]] = _ranked(
        edge_flow_fields((APP_CATEGORY_ID, "categories"))
    )
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: CategoryMetric | MISSING = Field(default=MISSING, init=False)
    metrics: list[CategoryMetric] | MISSING = MISSING
    categories: list[int] | MISSING = MISSING
    resolve_category_names: bool | MISSING = MISSING
    filters: list[EdgeFlowFilter] | MISSING = Field(default=MISSING, init=False)


class EdgeCategoryMetricsItem(VcoModel):
    name: int | str | MISSING = MISSING
    category: int | MISSING = MISSING
    packets_rx: int | MISSING = MISSING
    packets_tx: int | MISSING = MISSING
    total_packets: int | MISSING = MISSING
    bytes_rx: int | MISSING = MISSING
    bytes_tx: int | MISSING = MISSING
    total_bytes: int | MISSING = MISSING
    flow_count: int | MISSING = MISSING
    count: int | MISSING = MISSING
    metrics: dict[str, int] | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge Dest Metrics request / response
# ---------------------------------------------------------------------------


class GetEdgeDestMetrics(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[EdgeFlowFilter]]] = _DEST_FILTERABLE_NONE
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: DestMetric | MISSING = Field(default=MISSING, init=False)
    metrics: list[DestMetric] | MISSING = MISSING
    destinations: list[str] | MISSING = MISSING
    attribute: DestAttribute | MISSING = MISSING
    filters: list[EdgeFlowFilter] | MISSING = Field(default=MISSING, init=False)


class EdgeDestMetricsItem(VcoModel):
    name: str | MISSING = MISSING
    dest_domain: str | MISSING = MISSING
    dest_ip: str | MISSING = MISSING
    dest_fqdn: Annotated[str | MISSING, Alias("destFQDN")] = MISSING
    packets_rx: int | MISSING = MISSING
    packets_tx: int | MISSING = MISSING
    total_packets: int | MISSING = MISSING
    bytes_rx: int | MISSING = MISSING
    bytes_tx: int | MISSING = MISSING
    total_bytes: int | MISSING = MISSING
    flow_count: int | MISSING = MISSING
    count: int | MISSING = MISSING
    metrics: dict[str, int] | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge Segment Metrics request / response
# ---------------------------------------------------------------------------


class GetEdgeSegmentMetrics(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[EdgeFlowFilter]]] = _ranked(
        edge_flow_fields((SEGMENT_ID, "segments"))
    )
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: SegmentMetric | MISSING = Field(default=MISSING, init=False)
    metrics: list[SegmentMetric] | MISSING = MISSING
    segments: list[int] | MISSING = MISSING
    filters: list[EdgeFlowFilter] | MISSING = Field(default=MISSING, init=False)


class EdgeSegmentMetricsItem(VcoModel):
    name: int | str | MISSING = MISSING
    segment: int | MISSING = MISSING
    packets_rx: int | MISSING = MISSING
    packets_tx: int | MISSING = MISSING
    total_packets: int | MISSING = MISSING
    bytes_rx: int | MISSING = MISSING
    bytes_tx: int | MISSING = MISSING
    total_bytes: int | MISSING = MISSING
    flow_count: int | MISSING = MISSING
    count: int | MISSING = MISSING
    metrics: dict[str, int] | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge OS Metrics request / response
# ---------------------------------------------------------------------------


class GetEdgeOsMetrics(VcoRequest):
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: OsMetric | MISSING = MISSING
    metrics: list[OsMetric] | MISSING = MISSING
    os: Annotated[list[str] | MISSING, Alias("os")] = MISSING
    resolve_os_names: bool | MISSING = MISSING


class EdgeOsMetricsItem(VcoModel):
    name: str | MISSING = MISSING
    os: Annotated[int | str | MISSING, Alias("os")] = MISSING
    packets_rx: int | MISSING = MISSING
    packets_tx: int | MISSING = MISSING
    total_packets: int | MISSING = MISSING
    bytes_rx: int | MISSING = MISSING
    bytes_tx: int | MISSING = MISSING
    total_bytes: int | MISSING = MISSING
    flow_count: int | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge OS Series request / response
# ---------------------------------------------------------------------------


class GetEdgeOsSeries(VcoRequest):
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: OsMetric | MISSING = MISSING
    metrics: list[OsMetric] | MISSING = MISSING
    os: Annotated[list[str] | MISSING, Alias("os")] = MISSING
    resolve_os_names: bool | MISSING = MISSING
    max_samples: int | MISSING = MISSING


class EdgeOsSeriesItem(VcoModel):
    name: str | MISSING = MISSING
    os: Annotated[int | str | MISSING, Alias("os")] = MISSING
    series: list[AppTimeSeries] | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge Network Interface Metrics request / response
# ---------------------------------------------------------------------------


class GetEdgeNetworkInterfaceMetrics(VcoRequest):
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    interval: ApiInterval
    metrics: list[NetworkInterfaceMetric] | MISSING = MISSING
    role: HaRole | MISSING = MISSING


class EdgeNetworkInterfaceMetricsItem(VcoModel):
    enterprise_logical_id: uuid.UUID | None | MISSING = MISSING
    edge_logical_id: uuid.UUID | None | MISSING = MISSING
    interface_name: str | None | MISSING = MISSING
    interface_type: str | None | MISSING = MISSING
    state: InterfaceState | None | MISSING = MISSING
    bytes_rx: int | None | MISSING = MISSING
    bytes_tx: int | None | MISSING = MISSING
    packets_rx: int | None | MISSING = MISSING
    packets_tx: int | None | MISSING = MISSING
    dropped_rx: int | None | MISSING = MISSING
    dropped_tx: int | None | MISSING = MISSING
    errors_rx: int | None | MISSING = MISSING
    errors_tx: int | None | MISSING = MISSING
    avg_pkt_size_rx: int | None | MISSING = MISSING
    avg_pkt_size_tx: int | None | MISSING = MISSING
    total_bytes: int | None | MISSING = MISSING
    total_packets: int | None | MISSING = MISSING
    total_dropped: int | None | MISSING = MISSING
    total_errors: int | None | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge Network Interface Series request / response
# ---------------------------------------------------------------------------


class GetEdgeNetworkInterfaceSeries(VcoRequest):
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    interval: ApiInterval
    metrics: list[NetworkInterfaceMetric] | MISSING = MISSING
    role: HaRole | MISSING = MISSING
    max_samples: int | MISSING = MISSING


class NetworkInterfaceNumericTimeSeries(VcoModel):
    data: list[float | None]
    metric: NetworkInterfaceMetric
    start_time: VcoTimestamp
    tick_interval: float
    min_: Annotated[float | None | MISSING, Alias("min")] = MISSING
    max_: Annotated[float | None | MISSING, Alias("max")] = MISSING
    total: float | None | MISSING = MISSING


class NetworkInterfaceStateTimeSeries(VcoModel):
    data: list[InterfaceState | None]
    metric: NetworkInterfaceMetric
    start_time: VcoTimestamp
    tick_interval: float
    min_: Annotated[InterfaceState | None | MISSING, Alias("min")] = MISSING
    max_: Annotated[InterfaceState | None | MISSING, Alias("max")] = MISSING
    total: InterfaceState | None | MISSING = MISSING


def _interface_time_series_discriminator(v: Any) -> str:
    metric = v.get("metric", "") if isinstance(v, dict) else getattr(v, "metric", "")
    if metric == NetworkInterfaceMetric.STATE:
        return "state"
    return "numeric"


type NetworkInterfaceTimeSeries = Annotated[
    Annotated[NetworkInterfaceNumericTimeSeries, Tag("numeric")]
    | Annotated[NetworkInterfaceStateTimeSeries, Tag("state")],
    Discriminator(_interface_time_series_discriminator),
]


class EdgeNetworkInterfaceSeriesItem(VcoModel):
    name: str | MISSING = MISSING
    series: list[NetworkInterfaceTimeSeries] | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge App Link Metrics request / response
# ---------------------------------------------------------------------------


class GetEdgeAppLinkMetrics(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[EdgeFlowFilter]]] = FilterSpec(
        edge_flow_fields(), EDGE_FLOW_WIRE
    )
    id_: Annotated[int, Alias("id"), Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    enterprise_id: OptionalEnterpriseId = MISSING
    interval: ApiInterval
    metrics: list[AppLinkMetric] | MISSING = MISSING
    filters: list[EdgeFlowFilter] | MISSING = Field(default=MISSING, init=False)


class EdgeAppLinkMetricsItem(VcoModel):
    name: int | str | MISSING = MISSING
    link_id: Annotated[int | MISSING, Resolvable(LinkIdentity, lambda i: i.id)] = (
        MISSING
    )
    link_logical_id: Annotated[
        uuid.UUID | MISSING, Resolvable(LinkIdentity, lambda i: i.internal_id)
    ] = MISSING
    packets_rx: int | MISSING = MISSING
    packets_tx: int | MISSING = MISSING
    total_packets: int | MISSING = MISSING
    bytes_rx: int | MISSING = MISSING
    bytes_tx: int | MISSING = MISSING
    total_bytes: int | MISSING = MISSING
    flow_count: int | MISSING = MISSING
    count: int | MISSING = MISSING
    metrics: dict[str, int] | MISSING = MISSING
    service_groups: list[str] | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge App Link Series request / response
# ---------------------------------------------------------------------------


class GetEdgeAppLinkSeries(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[EdgeFlowFilter]]] = _ranked(
        edge_flow_fields((LINK_ID, "links"))
    )
    id_: Annotated[int, Alias("id"), Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    enterprise_id: OptionalEnterpriseId = MISSING
    interval: ApiInterval
    metrics: list[AppLinkMetric] | MISSING = MISSING
    limit: int | MISSING = MISSING
    sort: AppLinkMetric | MISSING = Field(default=MISSING, init=False)
    links: list[int] | MISSING = MISSING
    filters: list[EdgeFlowFilter] | MISSING = Field(default=MISSING, init=False)
    max_samples: int | MISSING = MISSING
    """Honored by the VCO, though its published schema leaves it out."""


class EdgeAppLinkSeriesItem(VcoModel):
    name: int | str | MISSING = MISSING
    link_id: Annotated[int | MISSING, Resolvable(LinkIdentity, lambda i: i.id)] = (
        MISSING
    )
    link_logical_id: Annotated[
        uuid.UUID | MISSING, Resolvable(LinkIdentity, lambda i: i.internal_id)
    ] = MISSING
    series: list[AppTimeSeries] | MISSING = MISSING
    service_groups: list[str] | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge Category Series request / response
# ---------------------------------------------------------------------------


class GetEdgeCategorySeries(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[EdgeFlowFilter]]] = _ranked(
        edge_flow_fields((APP_CATEGORY_ID, "categories"))
    )
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: CategoryMetric | MISSING = Field(default=MISSING, init=False)
    metrics: list[CategoryMetric] | MISSING = MISSING
    categories: list[TextId] | MISSING = MISSING
    resolve_category_names: bool | MISSING = MISSING
    max_samples: int | MISSING = MISSING
    filters: list[EdgeFlowFilter] | MISSING = Field(default=MISSING, init=False)


class EdgeCategorySeriesItem(VcoModel):
    name: int | str | MISSING = MISSING
    category: int | MISSING = MISSING
    series: list[AppTimeSeries] | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge Dest Series request / response
# ---------------------------------------------------------------------------


class GetEdgeDestSeries(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[EdgeFlowFilter]]] = _DEST_FILTERABLE_NONE
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: DestMetric | MISSING = Field(default=MISSING, init=False)
    destinations: list[str] | MISSING = MISSING
    attribute: DestAttribute | MISSING = MISSING
    max_samples: int | MISSING = MISSING
    filters: list[EdgeFlowFilter] | MISSING = Field(default=MISSING, init=False)


class EdgeDestSeriesItem(VcoModel):
    name: str | MISSING = MISSING
    dest_domain: str | MISSING = MISSING
    dest_ip: str | MISSING = MISSING
    dest_fqdn: Annotated[str | MISSING, Alias("destFQDN")] = MISSING
    series: list[AppTimeSeries] | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge Device Series request / response
# ---------------------------------------------------------------------------


class GetEdgeDeviceSeries(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[EdgeFlowFilter]]] = _ranked(edge_flow_fields())
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: DeviceMetric | MISSING = Field(default=MISSING, init=False)
    metrics: list[DeviceMetric] | MISSING = MISSING
    devices: list[str] | MISSING = MISSING
    max_samples: int | MISSING = MISSING
    filters: list[EdgeFlowFilter] | MISSING = Field(default=MISSING, init=False)


class EdgeDeviceSeriesItem(VcoModel):
    name: str | MISSING = MISSING
    device_mac: str | MISSING = MISSING
    device_ip: str | MISSING = MISSING
    series: list[AppTimeSeries] | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge Segment Series request / response
# ---------------------------------------------------------------------------


class GetEdgeSegmentSeries(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[EdgeFlowFilter]]] = _ranked(
        edge_flow_fields((SEGMENT_ID, "segments"))
    )
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: SegmentMetric | MISSING = Field(default=MISSING, init=False)
    metrics: list[SegmentMetric] | MISSING = MISSING
    segments: list[TextId] | MISSING = MISSING
    max_samples: int | MISSING = MISSING
    filters: list[EdgeFlowFilter] | MISSING = Field(default=MISSING, init=False)


class EdgeSegmentSeriesItem(VcoModel):
    name: int | str | MISSING = MISSING
    segment: int | MISSING = MISSING
    series: list[AppTimeSeries] | MISSING = MISSING


# ---------------------------------------------------------------------------
# Aggregate Edge Link Metrics request / response
# ---------------------------------------------------------------------------


class GetAggregateEdgeLinkMetrics(VcoRequest):
    interval: ApiInterval
    metrics: list[AggregateEdgeLinkMetric] | MISSING = MISSING
    enterprises: list[int] | MISSING = MISSING


class AggregateEdgeLinkMetricsLink(VcoModel):
    enterprise_logical_id: uuid.UUID | None | MISSING = MISSING
    edge_logical_id: uuid.UUID | None | MISSING = MISSING
    link_logical_id: str | None | MISSING = MISSING
    enterprise_name: str | None | MISSING = MISSING
    enterprise_id: int | None | MISSING = MISSING
    enterprise_proxy_id: int | None | MISSING = MISSING
    enterprise_proxy_name: str | None | MISSING = MISSING

    edge_name: str | None | MISSING = MISSING
    edge_id: Annotated[
        int | None | MISSING, Resolvable(EdgeIdentity, lambda i: i.id)
    ] = MISSING
    edge_serial_number: str | None | MISSING = MISSING
    edge_ha_serial_number: str | None | MISSING = MISSING
    edge_model_number: str | None | MISSING = MISSING
    edge_state: EdgeState | None | MISSING = MISSING
    edge_system_up_since: VcoTimestamp | None | MISSING = MISSING
    edge_service_up_since: VcoTimestamp | None | MISSING = MISSING
    edge_last_contact: VcoTimestamp | None | MISSING = MISSING
    edge_latitude: float | None | MISSING = MISSING
    edge_longitude: float | None | MISSING = MISSING

    display_name: str | None | MISSING = MISSING
    isp: str | None | MISSING = MISSING
    interface: str | None | MISSING = MISSING
    internal_id: str | None | MISSING = MISSING
    link_id: Annotated[
        int | None | MISSING, Resolvable(LinkIdentity, lambda i: i.id)
    ] = MISSING
    link_ip_address: str | None | MISSING = MISSING
    link_ip_v6_address: str | None | MISSING = MISSING
    link_state: LinkState | None | MISSING = MISSING
    link_last_active: VcoTimestamp | None | MISSING = MISSING
    link_vpn_state: LinkVpnState | None | MISSING = MISSING
    link_mode: LinkMode | None | MISSING = MISSING
    link_backup_state: LinkBackupState | None | MISSING = MISSING
    edge_to_edge_encryption: int | None | MISSING = MISSING
    network_type: LinkNetworkType | None | MISSING = MISSING


class AggregateEdgeLinkMetricsItem(VcoModel):
    link_id: Annotated[int | MISSING, Resolvable(LinkIdentity, lambda i: i.id)] = (
        MISSING
    )
    name: str | MISSING = MISSING
    link: AggregateEdgeLinkMetricsLink | MISSING = MISSING
    link_logical_id: str | MISSING = MISSING
    edge_logical_id: uuid.UUID | MISSING = MISSING
    state: Annotated[LinkState | None | MISSING, BeforeValidator(_zero_to_none)] = (
        MISSING
    )

    bytes_rx: int | MISSING = MISSING
    bytes_tx: int | MISSING = MISSING
    total_bytes: int | MISSING = MISSING
    packets_rx: int | MISSING = MISSING
    packets_tx: int | MISSING = MISSING
    total_packets: int | MISSING = MISSING

    p1_bytes_rx: int | MISSING = MISSING
    p1_bytes_tx: int | MISSING = MISSING
    p1_packets_rx: int | MISSING = MISSING
    p1_packets_tx: int | MISSING = MISSING
    p2_bytes_rx: int | MISSING = MISSING
    p2_bytes_tx: int | MISSING = MISSING
    p2_packets_rx: int | MISSING = MISSING
    p2_packets_tx: int | MISSING = MISSING
    p3_bytes_rx: int | MISSING = MISSING
    p3_bytes_tx: int | MISSING = MISSING
    p3_packets_rx: int | MISSING = MISSING
    p3_packets_tx: int | MISSING = MISSING

    control_bytes_rx: int | MISSING = MISSING
    control_bytes_tx: int | MISSING = MISSING
    control_packets_rx: int | MISSING = MISSING
    control_packets_tx: int | MISSING = MISSING

    p1_encrypted_bytes_rx: int | MISSING = MISSING
    p1_encrypted_bytes_tx: int | MISSING = MISSING
    p1_encrypted_packets_rx: int | MISSING = MISSING
    p1_encrypted_packets_tx: int | MISSING = MISSING
    p2_encrypted_bytes_rx: int | MISSING = MISSING
    p2_encrypted_bytes_tx: int | MISSING = MISSING
    p2_encrypted_packets_rx: int | MISSING = MISSING
    p2_encrypted_packets_tx: int | MISSING = MISSING
    p3_encrypted_bytes_rx: int | MISSING = MISSING
    p3_encrypted_bytes_tx: int | MISSING = MISSING
    p3_encrypted_packets_rx: int | MISSING = MISSING
    p3_encrypted_packets_tx: int | MISSING = MISSING
    control_encrypted_bytes_rx: int | MISSING = MISSING
    control_encrypted_bytes_tx: int | MISSING = MISSING
    control_encrypted_packets_rx: int | MISSING = MISSING
    control_encrypted_packets_tx: int | MISSING = MISSING
    encrypted_bytes_rx: int | MISSING = MISSING
    encrypted_bytes_tx: int | MISSING = MISSING
    encrypted_packets_rx: int | MISSING = MISSING
    encrypted_packets_tx: int | MISSING = MISSING
    unencrypted_bytes_rx: int | MISSING = MISSING
    unencrypted_bytes_tx: int | MISSING = MISSING
    unencrypted_packets_rx: int | MISSING = MISSING
    unencrypted_packets_tx: int | MISSING = MISSING

    best_jitter_ms_rx: float | MISSING = MISSING
    best_jitter_ms_tx: float | MISSING = MISSING
    best_latency_ms_rx: float | MISSING = MISSING
    best_latency_ms_tx: float | MISSING = MISSING
    best_loss_pct_rx: float | MISSING = MISSING
    best_loss_pct_tx: float | MISSING = MISSING
    bps_of_best_path_rx: float | MISSING = MISSING
    bps_of_best_path_tx: float | MISSING = MISSING

    signal_strength: float | MISSING = MISSING
    score_tx: float | MISSING = MISSING
    score_rx: float | MISSING = MISSING
    auto_dual_mode: Annotated[str | None | MISSING, BeforeValidator(_zero_to_none)] = (
        MISSING
    )


# ---------------------------------------------------------------------------
# Gateway Status Metrics request / response
# ---------------------------------------------------------------------------


class GetGatewayStatusMetrics(VcoRequest):
    gateway_id: Annotated[int, Resolvable(GatewayIdentity, lambda i: i.id)] = Field(
        description="VCO gateway ID"
    )
    interval: ApiInterval
    metrics: list[GatewayStatusMetric] | MISSING = MISSING


class GatewayStatusMetricsResult(VcoModel):
    tunnel_count: MetricSummary | MISSING = MISSING
    tunnel_count_v6: MetricSummary | MISSING = MISSING
    cpu_pct: MetricSummary | MISSING = MISSING
    memory_pct: MetricSummary | MISSING = MISSING
    flow_count: MetricSummary | MISSING = MISSING
    handoff_queue_drops: MetricSummary | MISSING = MISSING
    connected_edges: MetricSummary | MISSING = MISSING
    total: int | MISSING = MISSING


# ---------------------------------------------------------------------------
# Gateway Status Series request / response
# ---------------------------------------------------------------------------


class GetGatewayStatusSeries(VcoRequest):
    enterprise_id: OptionalEnterpriseId = MISSING
    gateway_id: Annotated[int, Resolvable(GatewayIdentity, lambda i: i.id)] = Field(
        description="VCO gateway ID"
    )
    interval: ApiInterval
    metrics: list[GatewayStatusMetric] | MISSING = MISSING


class GatewayStatusSeriesItem(VcoModel):
    """One point of a gateway status series."""

    start_time: VcoTimestamp
    end_time: VcoTimestamp | MISSING = MISSING
    tunnel_count: float | None | MISSING = MISSING
    tunnel_count_v6: float | None | MISSING = MISSING
    cpu_pct: float | None | MISSING = MISSING
    memory_pct: float | None | MISSING = MISSING
    flow_count: float | None | MISSING = MISSING
    handoff_queue_drops: float | None | MISSING = MISSING
    connected_edges: float | None | MISSING = MISSING


class GatewayStatusSeriesResult(VcoModel):
    series: list[GatewayStatusSeriesItem] | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge Firewall IDPS Metrics request / response
# ---------------------------------------------------------------------------


class GetEdgeFirewallIdpsMetrics(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[FirewallFilter]]] = _firewall((), IDPS_RANKS)
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    view_by: FirewallIdpsViewBy = Field(description="Dimension to group results by")
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: FirewallIdpsMetric | MISSING = Field(default=MISSING, init=False)
    metrics: list[FirewallIdpsMetric] | MISSING = MISSING
    other: bool | MISSING = MISSING


class FirewallIdpsMetricsItem(VcoModel):
    name: str | MISSING = MISSING
    threats_count: int | MISSING = MISSING
    critical_threats_count: int | MISSING = MISSING
    major_threats_count: int | MISSING = MISSING
    minor_threats_count: int | MISSING = MISSING
    signature_id: int | MISSING = MISSING
    signature_category: str | MISSING = MISSING
    threat_impact: str | MISSING = MISSING
    threat_impact_alias: str | MISSING = MISSING
    edge_logical_id: Annotated[
        uuid.UUID | MISSING, Resolvable(EdgeIdentity, lambda i: i.logical_id)
    ] = MISSING


# ---------------------------------------------------------------------------
# Edge Firewall IDPS Series request / response
# ---------------------------------------------------------------------------


class GetEdgeFirewallIdpsSeries(VcoRequest):
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    view_by: FirewallIdpsSeriesViewBy
    max_samples: int
    interval: ApiInterval
    metrics: list[FirewallIdpsMetric] | MISSING = MISSING


class FirewallIdpsTimeSeries(VcoModel):
    data: list[float | None]
    metric: FirewallIdpsMetric
    start_time: VcoTimestamp
    tick_interval: float
    min_: Annotated[float | None | MISSING, Alias("min")] = MISSING
    max_: Annotated[float | None | MISSING, Alias("max")] = MISSING
    total: float | None | MISSING = MISSING


class FirewallIdpsSeriesItem(VcoModel):
    name: str | MISSING = MISSING
    series: list[FirewallIdpsTimeSeries] | MISSING = MISSING


# ---------------------------------------------------------------------------
# Edge Firewall Malicious IP Metrics request / response
# ---------------------------------------------------------------------------


class GetEdgeFirewallMaliciousIpMetrics(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[FirewallFilter]]] = _firewall(
        (), MALICIOUS_IP_RANKS
    )
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    view_by: FirewallMaliciousIpViewBy
    metrics: list[FirewallMaliciousIpMetric]
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: FirewallMaliciousIpMetric | MISSING = Field(default=MISSING, init=False)


class FirewallMaliciousIpMetricsItem(VcoModel):
    name: str | MISSING = MISSING
    threats_count: int | MISSING = MISSING
    monitored_threats_count: int | MISSING = MISSING
    blocked_threats_count: int | MISSING = MISSING
    edge_logical_id: Annotated[
        uuid.UUID | MISSING, Resolvable(EdgeIdentity, lambda i: i.logical_id)
    ] = MISSING


# ---------------------------------------------------------------------------
# Edge Firewall URL Category Metrics request / response
# ---------------------------------------------------------------------------


class GetEdgeFirewallUrlCategoryMetrics(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[FirewallFilter]]] = _firewall(
        URL_CATEGORY_FIELDS, URL_CATEGORY_RANKS
    )
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    view_by: FirewallUrlCategoryViewBy
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: FirewallUrlCategoryMetric | MISSING = Field(default=MISSING, init=False)
    metrics: list[FirewallUrlCategoryMetric] | MISSING = MISSING
    filters: list[FirewallFilter] | MISSING = Field(default=MISSING, init=False)
    other: bool | MISSING = MISSING


class FirewallUrlCategoryMetricsItem(VcoModel):
    name: str | MISSING = MISSING
    threats_count: int | MISSING = MISSING
    urls_blocked_count: int | MISSING = MISSING
    urls_monitored_count: int | MISSING = MISSING
    urls_allowed_count: int | MISSING = MISSING
    edge_logical_id: Annotated[
        uuid.UUID | MISSING, Resolvable(EdgeIdentity, lambda i: i.logical_id)
    ] = MISSING


# ---------------------------------------------------------------------------
# Edge Firewall URL Reputation Metrics request / response
# ---------------------------------------------------------------------------


class GetEdgeFirewallUrlReputationMetrics(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[FirewallFilter]]] = _firewall(
        (), URL_REPUTATION_RANKS
    )
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    view_by: FirewallUrlReputationViewBy
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: FirewallUrlReputationMetric | MISSING = Field(default=MISSING, init=False)
    metrics: list[FirewallUrlReputationMetric] | MISSING = MISSING


class FirewallUrlReputationMetricsItem(VcoModel):
    name: str | MISSING = MISSING
    threats_count: int | MISSING = MISSING
    urls_high_risk_count: int | MISSING = MISSING
    urls_medium_risk_count: int | MISSING = MISSING
    urls_low_risk_count: int | MISSING = MISSING
    urls_trustworthy_count: int | MISSING = MISSING
    urls_suspicious_count: int | MISSING = MISSING
    urls_blocked_count: int | MISSING = MISSING
    urls_monitored_count: int | MISSING = MISSING
    urls_allowed_count: int | MISSING = MISSING
    edge_logical_id: Annotated[
        uuid.UUID | MISSING, Resolvable(EdgeIdentity, lambda i: i.logical_id)
    ] = MISSING


# ---------------------------------------------------------------------------
# Enterprise Firewall IDPS Metrics request / response
# ---------------------------------------------------------------------------


class GetEnterpriseFirewallIdpsMetrics(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[FirewallFilter]]] = _firewall(
        IDPS_FIELDS, IDPS_RANKS
    )
    enterprise_id: OptionalEnterpriseId = MISSING
    view_by: EnterpriseFirewallIdpsViewBy
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: EnterpriseFirewallIdpsMetric | MISSING = Field(default=MISSING, init=False)
    metrics: list[EnterpriseFirewallIdpsMetric] | MISSING = MISSING
    other: bool | MISSING = MISSING
    with_: Annotated[list[EnterpriseFirewallIdpsWith] | MISSING, Alias("with")] = (
        MISSING
    )
    edge_logical_ids: list[str] | MISSING = MISSING
    filters: list[FirewallFilter] | MISSING = Field(default=MISSING, init=False)


# ---------------------------------------------------------------------------
# Enterprise Firewall Edge Count Metrics request / response
# ---------------------------------------------------------------------------


class GetEnterpriseFirewallEdgeCountMetrics(VcoRequest):
    enterprise_id: OptionalEnterpriseId = MISSING
    interval: ApiInterval


class EnterpriseFirewallEdgeCountMetricsResult(VcoModel):
    total_edges_count: int | MISSING = MISSING
    impacted_edges_count: int | MISSING = MISSING


# ---------------------------------------------------------------------------
# Enterprise Firewall Edge Summary Metrics request / response
# ---------------------------------------------------------------------------


class GetEnterpriseFirewallEdgeSummaryMetrics(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[FirewallFilter]]] = _firewall(
        (), EDGE_SUMMARY_RANKS, default_sort=EDGE_SUMMARY_DEFAULT_RANK
    )
    enterprise_id: OptionalEnterpriseId = MISSING
    metrics: list[EnterpriseFirewallEdgeSummaryMetric]
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: EnterpriseFirewallEdgeSummarySortMetric | MISSING = Field(
        default=MISSING, init=False
    )
    edge_logical_ids: list[str] | MISSING = MISSING


class FirewallIdpsActions(VcoModel):
    threats_count: int | MISSING = MISSING
    detected_threats_count: int | MISSING = MISSING
    prevented_threats_count: int | MISSING = MISSING


class FirewallUrlActions(VcoModel):
    threats_count: int | MISSING = MISSING
    urls_blocked_count: int | MISSING = MISSING
    urls_monitored_count: int | MISSING = MISSING
    urls_allowed_count: int | MISSING = MISSING


class FirewallMaliciousIpActions(VcoModel):
    threats_count: int | MISSING = MISSING
    blocked_threats_count: int | MISSING = MISSING
    monitored_threats_count: int | MISSING = MISSING


class FirewallTotalActions(VcoModel):
    threats_count: int | MISSING = MISSING


class FirewallEdgeSummaryMetricsItem(VcoModel):
    name: str | MISSING = MISSING
    edge_logical_id: Annotated[
        uuid.UUID | MISSING, Resolvable(EdgeIdentity, lambda i: i.logical_id)
    ] = MISSING
    edge_id: Annotated[int | MISSING, Resolvable(EdgeIdentity, lambda i: i.id)] = (
        MISSING
    )
    idps_actions: FirewallIdpsActions | MISSING = MISSING
    url_cat_actions: FirewallUrlActions | MISSING = MISSING
    url_rep_actions: FirewallUrlActions | MISSING = MISSING
    mal_ip_actions: FirewallMaliciousIpActions | MISSING = MISSING
    total_actions: FirewallTotalActions | MISSING = MISSING


# ---------------------------------------------------------------------------
# Enterprise Firewall Malicious IP Metrics request / response
# ---------------------------------------------------------------------------


class GetEnterpriseFirewallMaliciousIpMetrics(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[FirewallFilter]]] = _firewall(
        (), MALICIOUS_IP_RANKS
    )
    enterprise_id: OptionalEnterpriseId = MISSING
    view_by: EnterpriseFirewallMaliciousIpViewBy
    metrics: list[FirewallMaliciousIpMetric]
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: FirewallMaliciousIpMetric | MISSING = Field(default=MISSING, init=False)
    with_: Annotated[list[EnterpriseFirewallMetricsWith] | MISSING, Alias("with")] = (
        MISSING
    )
    edge_logical_ids: list[str] | MISSING = MISSING


# ---------------------------------------------------------------------------
# Enterprise Firewall URL Category Metrics request / response
# ---------------------------------------------------------------------------


class GetEnterpriseFirewallUrlCategoryMetrics(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[FirewallFilter]]] = _firewall(
        ENTERPRISE_URL_CATEGORY_FIELDS, URL_CATEGORY_RANKS
    )
    enterprise_id: OptionalEnterpriseId = MISSING
    view_by: EnterpriseFirewallUrlCategoryViewBy
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: FirewallUrlCategoryMetric | MISSING = Field(default=MISSING, init=False)
    metrics: list[FirewallUrlCategoryMetric] | MISSING = MISSING
    other: bool | MISSING = MISSING
    with_: Annotated[list[EnterpriseFirewallMetricsWith] | MISSING, Alias("with")] = (
        MISSING
    )
    edge_logical_ids: list[str] | MISSING = MISSING
    filters: list[FirewallFilter] | MISSING = Field(default=MISSING, init=False)


# ---------------------------------------------------------------------------
# Enterprise Firewall URL Reputation Metrics request / response
# ---------------------------------------------------------------------------


class GetEnterpriseFirewallUrlReputationMetrics(FilterableRequest):
    filterable: ClassVar[FilterSpec[list[FirewallFilter]]] = _firewall(
        (), URL_REPUTATION_RANKS
    )
    enterprise_id: OptionalEnterpriseId = MISSING
    view_by: EnterpriseFirewallUrlReputationViewBy
    interval: ApiInterval
    limit: int | MISSING = MISSING
    sort: FirewallUrlReputationMetric | MISSING = Field(default=MISSING, init=False)
    metrics: list[FirewallUrlReputationMetric] | MISSING = MISSING
    with_: Annotated[list[EnterpriseFirewallMetricsWith] | MISSING, Alias("with")] = (
        MISSING
    )
    edge_logical_ids: list[str] | MISSING = MISSING


# ---------------------------------------------------------------------------
# NSD Tunnel Stats request / response
# ---------------------------------------------------------------------------


class GetNsdTunnelStats(VcoRequest):
    enterprise_id: OptionalEnterpriseId = MISSING
    nsd_logical_id: uuid.UUID = Field(description="NSD tunnel logical ID (UUID)")
    interval: ApiInterval
    metrics: list[NsdTunnelStatsMetric] | MISSING = MISSING


class NsdTunnelStatsSeries(VcoModel):
    data: list[int | None]
    metric: NsdTunnelStatsMetric
    start_time: VcoTimestamp
    tick_interval: float
    min_: Annotated[int | None | MISSING, Alias("min")] = MISSING
    max_: Annotated[int | None | MISSING, Alias("max")] = MISSING
    total: int | None | MISSING = MISSING


class NsdTunnelStatsResultItem(VcoModel):
    data_center_public_ip: str | MISSING = MISSING
    gateway_ip: str | None | MISSING = MISSING
    series: list[NsdTunnelStatsSeries] | MISSING = MISSING


# ---------------------------------------------------------------------------
# NSD Edge Tunnel Stats request / response
# ---------------------------------------------------------------------------


class GetNsdEdgeTunnelStats(VcoRequest):
    enterprise_id: OptionalEnterpriseId = MISSING
    nsd_logical_id: uuid.UUID = Field(description="NSD tunnel logical ID (UUID)")
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    interval: ApiInterval
    metrics: list[NsdTunnelStatsMetric] | MISSING = MISSING


class NsdEdgeTunnelStatsResultItem(VcoModel):
    nvs_public_ip: str | MISSING = MISSING
    edge_logical_id: uuid.UUID | MISSING = MISSING
    edge_ip: str | None | MISSING = MISSING
    series: list[NsdTunnelStatsSeries] | MISSING = MISSING


__all__ = [
    "AggregateEdgeLinkMetricsItem",
    "AggregateEdgeLinkMetricsLink",
    "AppTimeSeries",
    "DeviceInfo",
    "EdgeAppLinkMetricsItem",
    "EdgeAppLinkSeriesItem",
    "EdgeAppMetrics",
    "EdgeAppMetricsItem",
    "EdgeAppSeriesItem",
    "EdgeCategoryMetricsItem",
    "EdgeCategorySeriesItem",
    "EdgeDestMetricsItem",
    "EdgeDestSeriesItem",
    "EdgeDeviceMetricsItem",
    "EdgeDeviceSeriesItem",
    "EdgeFlowFilter",
    "EdgeLinkMetricsItem",
    "EdgeLinkMetricsLink",
    "EdgeLinkSeriesItem",
    "EdgeNetworkInterfaceMetricsItem",
    "EdgeNetworkInterfaceSeriesItem",
    "EdgeOsMetricsItem",
    "EdgeOsSeriesItem",
    "EdgeSegmentMetricsItem",
    "EdgeSegmentSeriesItem",
    "EdgeStatusMetricsResult",
    "EdgeStatusSeriesPoint",
    "EdgeStatusSeriesResult",
    "EnterpriseAppOtherMetrics",
    "EnterpriseFirewallEdgeCountMetricsResult",
    "EnterpriseFlowFilter",
    "EnterpriseFlowMetricsItem",
    "FirewallEdgeSummaryMetricsItem",
    "FirewallIdpsActions",
    "FirewallIdpsMetricsItem",
    "FirewallIdpsSeriesItem",
    "FirewallIdpsTimeSeries",
    "FirewallMaliciousIpActions",
    "FirewallMaliciousIpMetricsItem",
    "FirewallTotalActions",
    "FirewallUrlActions",
    "FirewallUrlCategoryMetricsItem",
    "FirewallUrlReputationMetricsItem",
    "FlowVisibilityFilter",
    "FlowVisibilityFilters",
    "FlowVisibilityItem",
    "FlowVisibilitySortSpec",
    "GatewayStatusMetricsResult",
    "GatewayStatusSeriesItem",
    "GatewayStatusSeriesResult",
    "GetAggregateEdgeLinkMetrics",
    "GetEdgeAppLinkMetrics",
    "GetEdgeAppLinkSeries",
    "GetEdgeAppMetrics",
    "GetEdgeAppSeries",
    "GetEdgeCategoryMetrics",
    "GetEdgeCategorySeries",
    "GetEdgeDestMetrics",
    "GetEdgeDestSeries",
    "GetEdgeDeviceMetrics",
    "GetEdgeDeviceSeries",
    "GetEdgeFirewallIdpsMetrics",
    "GetEdgeFirewallIdpsSeries",
    "GetEdgeFirewallMaliciousIpMetrics",
    "GetEdgeFirewallUrlCategoryMetrics",
    "GetEdgeFirewallUrlReputationMetrics",
    "GetEdgeFlowVisibilityMetrics",
    "GetEdgeLinkMetrics",
    "GetEdgeLinkSeries",
    "GetEdgeNetworkInterfaceMetrics",
    "GetEdgeNetworkInterfaceSeries",
    "GetEdgeOsMetrics",
    "GetEdgeOsSeries",
    "GetEdgeSdwanPeerPathMetrics",
    "GetEdgeSdwanPeerPathSeries",
    "GetEdgeSegmentMetrics",
    "GetEdgeSegmentSeries",
    "GetEdgeStatusMetrics",
    "GetEdgeStatusSeries",
    "GetEnterpriseEdgeLinkStatus",
    "GetEnterpriseEdgeLinkStatusResultItem",
    "GetEnterpriseFirewallEdgeCountMetrics",
    "GetEnterpriseFirewallEdgeSummaryMetrics",
    "GetEnterpriseFirewallIdpsMetrics",
    "GetEnterpriseFirewallMaliciousIpMetrics",
    "GetEnterpriseFirewallUrlCategoryMetrics",
    "GetEnterpriseFirewallUrlReputationMetrics",
    "GetEnterpriseFlowMetrics",
    "GetGatewayStatusMetrics",
    "GetGatewayStatusSeries",
    "GetNsdEdgeTunnelStats",
    "GetNsdTunnelStats",
    "LinkAutoDualModeTimeSeries",
    "LinkNumericTimeSeries",
    "LinkPair",
    "LinkStateTimeSeries",
    "LinkTimeSeries",
    "NsdEdgeTunnelStatsResultItem",
    "NsdTunnelStatsResultItem",
    "NsdTunnelStatsSeries",
    "PathTimeSeries",
    "SdwanEdgePeerPathLink",
    "SdwanEdgePeerPathMetricsItem",
    "SdwanEdgePeerPathPair",
    "SdwanEdgePeerPathSeriesItem",
]
