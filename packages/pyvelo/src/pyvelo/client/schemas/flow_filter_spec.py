"""What the flow methods filter and sort on; the VCO ANDs one flat list.

| rule | meaning |
| --- | --- |
| selector | top-level ``==``/``in`` on the grouping: series return every group named |
| rank | one metric, descending, ``total_bytes`` by default: else lowest IDs win |
| counters | only on visibility: ranked reads test rollup rows, not group totals |
| ``host_name`` | edge reads only, as ``client``; its negations are inexact |
| visibility | one server sort key: a ``sortBy`` attribute or a rank |
"""

from dataclasses import replace
from typing import Final

from pyvelo.client.enums.metrics import DestAttribute
from pyvelo.client.filters.spec import (
    Field,
    Integer,
    Server,
    Text,
    client,
    param,
    server,
)
from pyvelo.client.filters.wire import FLAT_ORDERED_OPS, FLAT_TEXT_OPS
from pyvelo.client.schemas.filter_ids import EDGE_LOGICAL_ID
from pyvelo.core.filters import EQUALITY_OPS, Op, S, SortKey

_POSITIVE_TEXT: Final[frozenset[Op]] = frozenset(
    {"==", "in", "contains", "starts_with"}
)

RANKS: Final[dict[str, str]] = {
    "total_bytes": "totalBytes",
    "bytes_rx": "bytesRx",
    "bytes_tx": "bytesTx",
    "total_packets": "totalPackets",
    "packets_rx": "packetsRx",
    "packets_tx": "packetsTx",
}
DEFAULT_RANK: Final[tuple[SortKey, ...]] = (S.total_bytes.desc(),)

APP_ID: Final = Field("app_id", Integer, server("application"), ops=EQUALITY_OPS)
APP_CATEGORY_ID: Final = Field(
    "app_category_id", Integer, server("category"), ops=EQUALITY_OPS
)
SEGMENT_ID: Final = Field("segment_id", Integer, server("segmentId"), ops=EQUALITY_OPS)
LINK_ID: Final = Field("link_id", Integer, server("linkId"), ops=EQUALITY_OPS)
DEST_IP: Final = Field("dest_ip", Text, server("destIp"), ops=FLAT_TEXT_OPS)
DEST_FQDN: Final = Field("dest_fqdn", Text, server("destFQDN"), ops=FLAT_TEXT_OPS)
DEST_DOMAIN: Final = Field("dest_domain", Text, server("destDomain"), ops=FLAT_TEXT_OPS)

_SHARED: Final[tuple[Field, ...]] = (
    APP_ID,
    APP_CATEGORY_ID,
    SEGMENT_ID,
    Field("dest_port", Integer, server("destPort"), ops=FLAT_ORDERED_OPS),
    Field("transport", Integer, server("transport"), ops=EQUALITY_OPS),
    LINK_ID,
    Field("source_ip", Text, server("sourceIp"), ops=FLAT_TEXT_OPS),
    DEST_IP,
    DEST_FQDN,
    DEST_DOMAIN,
)
_HOST_NAME: Final = Field("host_name", Text, server("client"), ops=_POSITIVE_TEXT)


def _selector(field_: Field, request_field: str) -> Field:
    where = field_.where
    if not isinstance(where, Server):
        raise TypeError(f"selector field {field_.name!r} is not a server field")
    return replace(field_, where=param(request_field, server=where.vco_name))


def edge_flow_fields(*selectors: tuple[Field, str]) -> tuple[Field, ...]:
    """The fields of an edge's flow read, *selectors* sent in their request lists."""
    by_name = {field_.name: request_field for field_, request_field in selectors}
    return tuple(
        _selector(field_, by_name[field_.name]) if field_.name in by_name else field_
        for field_ in (*_SHARED, _HOST_NAME)
    )


_DEST_FIELDS: Final[dict[DestAttribute, Field]] = {
    DestAttribute.DEST_IP: DEST_IP,
    DestAttribute.DEST_FQDN: DEST_FQDN,
    DestAttribute.DEST_DOMAIN: DEST_DOMAIN,
}


def dest_flow_fields(attribute: DestAttribute | None) -> tuple[Field, ...]:
    """The fields of a destination read grouped by *attribute*, selecting by it."""
    if attribute is None:
        return edge_flow_fields()
    return edge_flow_fields((_DEST_FIELDS[attribute], "destinations"))


EDGE_FIELDS: Final[tuple[Field, ...]] = (
    Field("edge_id", EDGE_LOGICAL_ID, server("edgeLogicalId")),
    Field("edge_logical_id", Text, server("edgeLogicalId"), ops=EQUALITY_OPS),
)
ENTERPRISE_FLOW_FIELDS: Final[tuple[Field, ...]] = (*_SHARED, *EDGE_FIELDS)


def _shown(name: str, vco_name: str, *, sort_name: str | None = None) -> Field:
    return Field(
        name,
        Text,
        server(vco_name),
        ops=FLAT_TEXT_OPS,
        sort="server" if sort_name else "client",
        sort_name=sort_name,
    )


def _counter(name: str, vco_name: str) -> Field:
    return Field(name, Integer, server(vco_name), ops=FLAT_ORDERED_OPS, sort="client")


VISIBILITY_FIELDS: Final[tuple[Field, ...]] = (
    Field(
        "app_id",
        Integer,
        server("application"),
        ops=FLAT_ORDERED_OPS,
        sort="server",
        item="application",
    ),
    Field(
        "app_category_id",
        Integer,
        server("appCategory"),
        ops=EQUALITY_OPS,
        sort="server",
        item="category",
    ),
    Field(
        "segment_id", Integer, server("segmentId"), ops=FLAT_ORDERED_OPS, sort="server"
    ),
    Field(
        "dest_port", Integer, server("destPort"), ops=FLAT_ORDERED_OPS, sort="server"
    ),
    Field("transport", Integer, server("transport"), ops=EQUALITY_OPS, sort="client"),
    Field("link_id", Integer, server("linkId"), ops=EQUALITY_OPS, sort="client"),
    _shown("source_ip", "sourceIp", sort_name="sourceIp"),
    _shown("dest_ip", "destIp", sort_name="destIp"),
    _shown("dest_fqdn", "destFqdn", sort_name="destFqdn"),
    _shown("dest_domain", "destDomain", sort_name="destDomain"),
    _shown("host_name", "hostName"),
    Field(
        "isp",
        Text,
        server("isp"),
        ops=FLAT_TEXT_OPS,
        server_ops=EQUALITY_OPS,
        sort="client",
    ),
    *(
        Field(
            name,
            Text,
            server(vco_name),
            ops=FLAT_TEXT_OPS,
            server_ops=EQUALITY_OPS,
            equality_ignores_case=True,
            sort="client",
        )
        for name, vco_name in (
            ("business_rule_name", "businessRuleName"),
            ("firewall_rule_name", "firewallRuleName"),
        )
    ),
    Field("next_hop", Text, client("next_hop"), ops=FLAT_TEXT_OPS, sort="client"),
    Field("route", Text, client("route"), ops=FLAT_TEXT_OPS, sort="client"),
    _counter("bytes_rx", "bytesRx"),
    _counter("bytes_tx", "bytesTx"),
    _counter("packets_rx", "packetsRx"),
    _counter("packets_tx", "packetsTx"),
    Field(
        "total_bytes",
        Integer,
        client("total_bytes"),
        ops=FLAT_ORDERED_OPS,
        sort="client",
    ),
    Field(
        "total_packets",
        Integer,
        client("total_packets"),
        ops=FLAT_ORDERED_OPS,
        sort="client",
    ),
)
