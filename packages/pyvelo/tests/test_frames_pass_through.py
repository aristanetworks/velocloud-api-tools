from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast, final
from uuid import UUID

import pytest
from pydantic import MISSING
from pyvelo.client import NotForOneEnterpriseError, OtherEnterpriseNamedError
from pyvelo.client.enums.metrics import (
    BasicMetricViewBy,
    DestMetric,
    EnterpriseFirewallIdpsWith,
    EnterpriseFirewallMetricsWith,
    NniMetric,
)
from pyvelo.client.filters.report import Reported
from pyvelo.client.schemas.metrics import (
    FirewallEdgeSummaryMetricsItem,
    FirewallIdpsMetricsItem,
    FirewallMaliciousIpMetricsItem,
    FirewallUrlCategoryMetricsItem,
    FirewallUrlReputationMetricsItem,
)
from pyvelo.client.schemas.monitoring import NniIdentifier
from pyvelo.core import ApiInterval
from pyvelo.core.filters import F
from pyvelo.frames._firewall import FILTERED_FIREWALL
from pyvelo.frames.enums import EnterpriseFirewallType
from pyvelo.frames.reader import FrameReader
from pyvelo.testing.operations import StubGroups

from ._client_support import make_client
from ._type_support import JsonObject, JsonValue, recorder

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Sequence

    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.frames import Frame

FIREWALL_ITEMS: dict[EnterpriseFirewallType, type[Any]] = {
    EnterpriseFirewallType.IDPS: FirewallIdpsMetricsItem,
    EnterpriseFirewallType.EDGE_SUMMARY: FirewallEdgeSummaryMetricsItem,
    EnterpriseFirewallType.MALICIOUS_IP: FirewallMaliciousIpMetricsItem,
    EnterpriseFirewallType.URL_CATEGORY: FirewallUrlCategoryMetricsItem,
    EnterpriseFirewallType.URL_REPUTATION: FirewallUrlReputationMetricsItem,
}

EDGE_UUID = UUID(int=1)
EDGE_LOGICAL_IDS = [str(EDGE_UUID), str(UUID(int=2))]
FILTERS = F.source_ip == "10.0.0.1"
WITH = ["edgeLogicalId"]

ACCEPTED: dict[str, set[EnterpriseFirewallType]] = {
    "edge_logical_ids": {
        EnterpriseFirewallType.EDGE_SUMMARY,
        EnterpriseFirewallType.MALICIOUS_IP,
        EnterpriseFirewallType.URL_REPUTATION,
    },
    "filters": {EnterpriseFirewallType.IDPS, EnterpriseFirewallType.URL_CATEGORY},
    "with_": {
        EnterpriseFirewallType.IDPS,
        EnterpriseFirewallType.MALICIOUS_IP,
        EnterpriseFirewallType.URL_CATEGORY,
        EnterpriseFirewallType.URL_REPUTATION,
    },
}
VALUES: dict[str, Any] = {
    "edge_logical_ids": EDGE_LOGICAL_IDS,
    "filters": FILTERS,
    "with_": WITH,
}
FIREWALL_CASES = [
    (type_, argument, type_ in accepted)
    for argument, accepted in ACCEPTED.items()
    for type_ in EnterpriseFirewallType
]


def _value(type_: EnterpriseFirewallType, argument: str) -> Any:
    if argument == "with_" and type_ is EnterpriseFirewallType.IDPS:
        return ["signatureId"]
    return VALUES[argument]


def _reason(type_: EnterpriseFirewallType, argument: str) -> str:
    if argument == "edge_logical_ids" and type_ in FILTERED_FIREWALL:
        return r"filter by edge with F\.edge_id instead"
    return f"the VCO method for it takes no {argument}; leave it out"


@pytest.fixture
def interval() -> ApiInterval:
    return ApiInterval(start=datetime(2026, 1, 1, tzinfo=UTC))


@final
class Stub(StubGroups):
    def __init__(self) -> None:
        self.requests: list[Any] = []
        self.given: list[dict[str, object]] = []

    @property
    def reader(self) -> FrameReader:
        return FrameReader(cast("VcoClientProtocol", cast("object", self)))

    async def get_enterprise_flow_metrics(
        self, request: Any, **_: object
    ) -> Reported[list[object]]:
        self.requests.append(request)
        return Reported([], None)

    async def get_link_quality_events(self, request: Any) -> object:
        self.requests.append(request)
        return SimpleNamespace(link_entries={})

    async def get_enterprise_nni_series(self, request: Any) -> Sequence[object]:
        self.requests.append(request)
        return []

    async def get_enterprise_firewall_edge_count_metrics(self, request: Any) -> object:
        self.requests.append(request)
        return SimpleNamespace(total_edges_count=2, impacted_edges_count=1)

    async def _firewall(self, request: Any, item: type[Any]) -> list[Any]:
        self.requests.append(request)
        payload: dict[str, Any] = {"name": "n", "edgeLogicalId": str(EDGE_UUID)}
        if item is FirewallIdpsMetricsItem:
            payload["threatImpactAlias"] = "High"
        return [item.model_validate(payload)]

    async def get_enterprise_firewall_idps_metrics(
        self, request: Any, **given: object
    ) -> Reported[list[Any]]:
        self.given.append(given)
        return Reported(await self._firewall(request, FirewallIdpsMetricsItem), None)

    async def get_enterprise_firewall_edge_summary_metrics(
        self, request: Any, **_: object
    ) -> Reported[list[Any]]:
        return Reported(
            await self._firewall(request, FirewallEdgeSummaryMetricsItem), None
        )

    async def get_enterprise_firewall_malicious_ip_metrics(
        self, request: Any, **_: object
    ) -> Reported[list[Any]]:
        return Reported(
            await self._firewall(request, FirewallMaliciousIpMetricsItem), None
        )

    async def get_enterprise_firewall_url_category_metrics(
        self, request: Any, **given: object
    ) -> Reported[list[Any]]:
        self.given.append(given)
        return Reported(
            await self._firewall(request, FirewallUrlCategoryMetricsItem), None
        )

    async def get_enterprise_firewall_url_reputation_metrics(
        self, request: Any, **_: object
    ) -> Reported[list[Any]]:
        return Reported(
            await self._firewall(request, FirewallUrlReputationMetricsItem), None
        )


@pytest.mark.anyio
async def test_flow_exclude_edge_hubs_sent(interval: ApiInterval) -> None:
    stub = Stub()

    _ = await stub.reader.get_enterprise_flow_metrics(
        interval, BasicMetricViewBy.DEST_IP, exclude_edge_hubs=True
    )

    assert stub.requests[0].exclude_edge_hubs is True


@pytest.mark.anyio
async def test_flow_exclude_edge_hubs_omitted_stays_missing(
    interval: ApiInterval,
) -> None:
    stub = Stub()

    frame = await stub.reader.get_enterprise_flow_metrics(
        interval, BasicMetricViewBy.DEST_IP, metrics=[DestMetric.BYTES_RX]
    )

    assert stub.requests[0].exclude_edge_hubs is MISSING
    assert frame.columns == ["enterprise_id", "dest_ip", "bytes_rx"]


@pytest.mark.anyio
async def test_qoe_sampling_sent(interval: ApiInterval) -> None:
    stub = Stub()

    _ = await stub.reader.get_edge_qoe_series(
        1, interval, minutes_per_sample=5, individual_scores=True
    )

    assert stub.requests[0].minutes_per_sample == 5
    assert stub.requests[0].individual_scores is True


@pytest.mark.anyio
async def test_qoe_sampling_omitted_stays_missing(interval: ApiInterval) -> None:
    stub = Stub()

    _ = await stub.reader.get_edge_qoe_series(1, interval)

    assert stub.requests[0].minutes_per_sample is MISSING
    assert stub.requests[0].individual_scores is MISSING


@pytest.mark.anyio
async def test_qoe_false_individual_scores_is_sent(interval: ApiInterval) -> None:
    stub = Stub()

    _ = await stub.reader.get_edge_qoe_series(1, interval, individual_scores=False)

    assert stub.requests[0].individual_scores is False


@pytest.mark.anyio
async def test_nni_sort_and_nnis_sent(interval: ApiInterval) -> None:
    stub = Stub()
    nnis = [
        NniIdentifier(gateway_logical_id=UUID(int=1), segment_logical_id=UUID(int=2))
    ]

    _ = await stub.reader.get_nni_series(interval, sort=NniMetric.BYTES_RX, nnis=nnis)

    assert stub.requests[0].sort == NniMetric.BYTES_RX
    assert stub.requests[0].nnis == nnis


@pytest.mark.anyio
async def test_nni_omitted_stay_missing(interval: ApiInterval) -> None:
    stub = Stub()

    _ = await stub.reader.get_nni_series(interval)

    assert stub.requests[0].sort is MISSING
    assert stub.requests[0].nnis is MISSING


@pytest.mark.anyio
@pytest.mark.parametrize(("type_", "argument", "accepted"), FIREWALL_CASES)
async def test_firewall_argument_sent_or_refused(
    interval: ApiInterval,
    type_: EnterpriseFirewallType,
    argument: str,
    accepted: bool,  # noqa: FBT001 (parametrized flag)
) -> None:
    stub = Stub()
    value = _value(type_, argument)
    call = stub.reader.get_enterprise_firewall_metrics(
        interval, type_, **{argument: value}
    )

    if accepted:
        _ = await call
        assert len(stub.requests) == 1
        sent = stub.requests[0]
        if argument == "with_":
            enum = (
                EnterpriseFirewallIdpsWith
                if type_ is EnterpriseFirewallType.IDPS
                else EnterpriseFirewallMetricsWith
            )
            assert sent.with_ == [enum(w) for w in value]
        elif argument == "filters":
            assert stub.given[0]["filters"] == value
        else:
            assert getattr(sent, argument) == value
        return
    with pytest.raises(
        ValueError,
        match=(
            f"^{argument} is not sent for type {type_.value}: "
            f"{_reason(type_, argument)}$"
        ),
    ):
        _ = await call
    assert stub.requests == []


@pytest.mark.anyio
@pytest.mark.parametrize(
    "type_",
    [
        EnterpriseFirewallType.IDPS,
        EnterpriseFirewallType.URL_CATEGORY,
        EnterpriseFirewallType.URL_REPUTATION,
    ],
)
async def test_firewall_omitted_stay_missing(
    interval: ApiInterval, type_: EnterpriseFirewallType
) -> None:
    stub = Stub()

    _ = await stub.reader.get_enterprise_firewall_metrics(interval, type_)

    sent = stub.requests[0]
    assert sent.edge_logical_ids is MISSING
    assert sent.with_ is MISSING
    assert getattr(sent, "filters", MISSING) is MISSING


@pytest.mark.anyio
@pytest.mark.parametrize("type_", list(FIREWALL_ITEMS))
async def test_firewall_empty_lists_are_not_given(
    interval: ApiInterval, type_: EnterpriseFirewallType
) -> None:
    stub = Stub()

    frame = await stub.reader.get_enterprise_firewall_metrics(
        interval, type_, edge_logical_ids=[], with_=[]
    )

    sent = stub.requests[0]
    assert sent.edge_logical_ids is MISSING
    assert getattr(sent, "with_", MISSING) is MISSING
    assert getattr(sent, "filters", MISSING) is MISSING
    plain = await stub.reader.get_enterprise_firewall_metrics(interval, type_)
    assert frame.columns == plain.columns


@pytest.mark.anyio
async def test_firewall_edge_count_accepts_empty_lists(interval: ApiInterval) -> None:
    stub = Stub()

    _ = await stub.reader.get_enterprise_firewall_metrics(
        interval, EnterpriseFirewallType.EDGE_COUNT, edge_logical_ids=[]
    )

    assert len(stub.requests) == 1


@pytest.mark.anyio
async def test_firewall_filters_refused_for_malicious_ip(
    interval: ApiInterval,
) -> None:
    stub = Stub()

    with pytest.raises(ValueError, match=r"^filters is not sent for type "):
        _ = await stub.reader.get_enterprise_firewall_metrics(
            interval, EnterpriseFirewallType.MALICIOUS_IP, filters=FILTERS
        )

    assert stub.requests == []


@pytest.mark.anyio
async def test_firewall_with_edge_logical_id_adds_column(
    interval: ApiInterval,
) -> None:
    stub = Stub()

    frame = await stub.reader.get_enterprise_firewall_metrics(
        interval, EnterpriseFirewallType.URL_CATEGORY, with_=["edgeLogicalId"]
    )

    assert frame.columns[-1] == "edge_logical_id"
    assert frame.rows[0]["edge_logical_id"] == str(EDGE_UUID)


@pytest.mark.anyio
async def test_firewall_with_does_not_duplicate_existing_column(
    interval: ApiInterval,
) -> None:
    stub = Stub()

    frame = await stub.reader.get_enterprise_firewall_metrics(
        interval,
        EnterpriseFirewallType.IDPS,
        with_=["signatureId", "threatImpactAlias"],
    )

    assert frame.columns.count("signature_id") == 1
    assert frame.columns[-1] == "threat_impact_alias"


@pytest.mark.anyio
async def test_idps_with_threat_impact_alias_fills_column(
    interval: ApiInterval,
) -> None:
    stub = Stub()

    frame = await stub.reader.get_enterprise_firewall_metrics(
        interval, EnterpriseFirewallType.IDPS, with_=["threatImpactAlias"]
    )

    assert frame.columns[-1] == "threat_impact_alias"
    assert frame.rows[0]["threat_impact_alias"] == "High"


HOUR = ApiInterval(
    start=datetime(2026, 1, 1, tzinfo=UTC), end=datetime(2026, 1, 1, 1, tzinfo=UTC)
)
PAGE_OF_ONE_EDGE: JsonObject = {
    "data": [{"id": 1, "name": "branch"}],
    "metaData": {"more": False},
}
READS_OF_ONE_ENTERPRISE: list[
    tuple[Callable[[FrameReader], Awaitable[Frame]], JsonValue, str, JsonValue]
] = [
    (
        lambda r: r.get_enterprise_flow_metrics(HOUR, BasicMetricViewBy.DEST_IP),
        [{"name": "192.0.2.1", "bytesRx": 1}],
        "enterpriseId",
        7,
    ),
    (lambda r: r.collect_edges(), PAGE_OF_ONE_EDGE, "enterpriseId", 7),
    (
        lambda r: r.get_aggregate_link_series(HOUR, bucket=timedelta(hours=1)),
        [{"linkId": 1, "bytesRx": 1}],
        "enterprises",
        [7],
    ),
]


@pytest.mark.parametrize(("read", "answer", "key", "named"), READS_OF_ONE_ENTERPRISE)
async def test_a_reader_on_a_customer_s_client_reads_that_enterprise(
    read: Callable[[FrameReader], Awaitable[Frame]],
    answer: JsonValue,
    key: str,
    named: JsonValue,
) -> None:
    sent: list[JsonObject] = []
    async with make_client(recorder(sent, answer)) as whole:
        frame = await read(FrameReader(whole.for_enterprise(7)))
    assert sent
    assert all(params[key] == named for params in sent)
    assert [row["enterprise_id"] for row in frame.rows] == [7]


def test_a_reader_for_another_enterprise_is_refused() -> None:
    acme = make_client(recorder([], {})).for_enterprise(7)
    with pytest.raises(OtherEnterpriseNamedError) as refused:
        _ = FrameReader(acme, enterprise_id=9)
    assert (refused.value.own, refused.value.named) == (7, 9)


@pytest.mark.parametrize(
    "read",
    [FrameReader.get_gateway_health_metrics, FrameReader.get_gateway_health_series],
)
async def test_gateway_health_needs_the_whole_client(
    read: Callable[[FrameReader, int, ApiInterval], Awaitable[Frame]],
) -> None:
    sent: list[JsonObject] = []
    async with make_client(recorder(sent, {})) as whole:
        with pytest.raises(NotForOneEnterpriseError):
            _ = await read(FrameReader(whole.for_enterprise(7)), 1, HOUR)
    assert sent == []
