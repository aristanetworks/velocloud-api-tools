"""What the firewall IDPS and URL category reads filter and rank by, in one ANDed list.

| rule | meaning |
| --- | --- |
| rank | one count, descending, ``threats_count`` by default |
| IDPS rank | ``threats_count`` only: the VCO fails on its other counts as a sort |
| URL category | ``segment_logical_id``, ``source_ip``; the enterprise adds the edge |
| undeclared | the VCO skips an unknown field or fails on it, so only these are sent |
"""

from typing import Final

from pyvelo.client.filters.spec import Field, Integer, Text, server
from pyvelo.client.filters.wire import FLAT_ORDERED_OPS, FLAT_TEXT_OPS
from pyvelo.client.schemas.flow_filter_spec import EDGE_FIELDS
from pyvelo.core.filters import EQUALITY_OPS, S, SortKey

IDPS_RANKS: Final[dict[str, str]] = {"threats_count": "threatsCount"}
URL_CATEGORY_RANKS: Final[dict[str, str]] = {
    "threats_count": "threatsCount",
    "urls_blocked_count": "urlsBlockedCount",
    "urls_monitored_count": "urlsMonitoredCount",
    "urls_allowed_count": "urlsAllowedCount",
}
FIREWALL_DEFAULT_RANK: Final[tuple[SortKey, ...]] = (S.threats_count.desc(),)

_SEGMENT: Final = Field(
    "segment_logical_id", Text, server("segmentLogicalId"), ops=EQUALITY_OPS
)
_SOURCE_IP: Final = Field("source_ip", Text, server("sourceIp"), ops=FLAT_TEXT_OPS)

IDPS_FIELDS: Final[tuple[Field, ...]] = (
    *EDGE_FIELDS,
    _SEGMENT,
    _SOURCE_IP,
    *(
        Field(name, Text, server(vco_name), ops=FLAT_TEXT_OPS)
        for name, vco_name in (
            ("dest_ip", "destIp"),
            ("threat_source_ip", "threatSourceIp"),
            ("threat_target_ip", "threatTargetIp"),
            ("signature_name", "signatureName"),
            ("signature_category", "signatureCategory"),
        )
    ),
    Field("dest_port", Integer, server("destPort"), ops=FLAT_ORDERED_OPS),
    Field(
        "signature_severity", Integer, server("signatureSeverity"), ops=FLAT_ORDERED_OPS
    ),
    Field("protocol", Integer, server("protocol"), ops=EQUALITY_OPS),
    Field("signature_id", Integer, server("signatureId"), ops=EQUALITY_OPS),
)
URL_CATEGORY_FIELDS: Final[tuple[Field, ...]] = (_SEGMENT, _SOURCE_IP)
ENTERPRISE_URL_CATEGORY_FIELDS: Final[tuple[Field, ...]] = (
    *EDGE_FIELDS,
    *URL_CATEGORY_FIELDS,
)
