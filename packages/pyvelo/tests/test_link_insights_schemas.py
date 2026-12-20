import json
from typing import cast

import httpx2
import pytest
from pydantic import BaseModel, TypeAdapter, ValidationError
from pyvelo.client.enums.link_quality import TrafficType
from pyvelo.client.enums.monitoring import (
    LinkInsightsWanLinkMode,
    LinkInsightsWanLinkType,
)
from pyvelo.client.schemas import GetEnterpriseEdgesItem
from pyvelo.client.schemas.monitoring import (
    DegradationDetailItem,
    DegradationSummaryItem,
    GetLinkDegradationDetails,
    GetLinkDegradationDetailsResult,
    GetLinkDegradationSummary,
    GetLinkDegradationSummaryResult,
    GetLinkFlapSummaryResult,
    GetLinkInsightsOverview,
    GetLinkInsightsOverviewResult,
    LinkFlapSummaryItem,
    TrafficTypeName,
)
from pyvelo.core import PaginatedResult
from pyvelo.core.filters import F
from pyvelo.testing import MockVcoClientFactory

from ._replay import Replay, missing_paths, recording, recording_names
from ._type_support import JsonObject, parse_json_object

_INTERVAL = {"start": "2026-08-01T00:00:00Z", "end": "2026-08-02T00:00:00Z"}
_ISP_FILTER = {"field": "isp", "operator": "is", "value": "A"}


def _result_model(name: str) -> type[BaseModel]:
    if name == "overview":
        return GetLinkInsightsOverviewResult
    if name == "edges":
        return PaginatedResult[GetEnterpriseEdgesItem]
    if name.startswith("flap_"):
        return GetLinkFlapSummaryResult
    if name.startswith("deg_"):
        return GetLinkDegradationSummaryResult
    if name.startswith("det_"):
        return GetLinkDegradationDetailsResult
    raise AssertionError(name)


@pytest.mark.parametrize("name", recording_names(), ids=str)
def test_every_recording_parses_without_dropping_keys(name: str) -> None:
    raw = recording(name)
    model = _result_model(name).model_validate(raw)
    dumped = model.model_dump(by_alias=True, exclude_unset=True)

    assert missing_paths(raw, dumped) == []


def test_details_request_takes_interval_with_a_page_link() -> None:
    request = GetLinkDegradationDetails.model_validate(
        {"interval": _INTERVAL, "nextPageLink": "t"}
    )

    body = json.loads(request.model_dump_json(by_alias=True, exclude_unset=True))

    assert "interval" in body
    assert body["nextPageLink"] == "t"


def test_details_request_requires_interval() -> None:
    with pytest.raises(ValidationError, match="interval"):
        _ = GetLinkDegradationDetails.model_validate({})
    with pytest.raises(ValidationError, match="interval"):
        _ = GetLinkDegradationDetails.model_validate({"nextPageLink": "t"})


def test_details_request_refuses_both_page_links() -> None:
    with pytest.raises(ValidationError, match="at most one"):
        _ = GetLinkDegradationDetails.model_validate(
            {"interval": _INTERVAL, "nextPageLink": "n", "prevPageLink": "p"}
        )


def test_details_page_size() -> None:
    assert GetLinkDegradationDetails.page_size_for(None) == 2048
    assert GetLinkDegradationDetails.page_size_for(10) == 10
    assert GetLinkDegradationDetails.page_size_for(5000) == 2048


async def test_overview_and_summary_send_filters(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        sent.append(cast("JsonObject", parse_json_object(request.content)["params"]))
        return httpx2.Response(200, json={"result": {}})

    client = await mock_vco_client(handler)

    _ = await client.monitoring.get_link_insights_overview.where(
        filters=F.isp == "A"
    ).send(GetLinkInsightsOverview.model_validate({"interval": _INTERVAL}))
    _ = await client.monitoring.get_link_degradation_summary.where(
        filters=F.isp == "A"
    ).send(
        GetLinkDegradationSummary.model_validate(
            {"interval": _INTERVAL, "viewBy": "link"}
        )
    )

    assert [p["filters"] for p in sent] == [_ISP_FILTER, _ISP_FILTER]


def test_flap_item_is_other() -> None:
    item = LinkFlapSummaryItem.model_validate(recording("flap_link_limit1")["data"][-1])

    assert item.is_other is True


async def test_replay_serves_details_pages_in_order(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    replay = Replay(
        {
            "monitoring/getLinkDegradationDetails": [
                "det_page1",
                "det_page2",
                "det_page3",
            ]
        }
    )
    client = await mock_vco_client(replay.handler)
    request = GetLinkDegradationDetails.model_validate(
        {"interval": _INTERVAL, "limit": 6}
    )

    pages = [
        page
        async for page in client.monitoring.get_link_degradation_details.send(
            request
        ).pages()
    ]

    expected = [
        DegradationDetailItem.model_validate(row)
        for row in recording("det_full")["data"]
    ]
    assert [item for page in pages for item in page] == expected
    assert len(replay.requests) == 3
    for body in replay.requests:
        assert "interval" in body["params"]
    assert "nextPageLink" not in replay.requests[0]["params"]
    assert all("nextPageLink" in body["params"] for body in replay.requests[1:])


def test_details_item_types_its_vocabularies() -> None:
    item = DegradationDetailItem.model_validate(
        {"trafficType": "VOICE", "wanLinkMode": "UNKNOWN", "wanLinkType": "WIRED"}
    )
    assert item.traffic_type is TrafficType.VOICE
    assert item.wan_link_mode == LinkInsightsWanLinkMode.UNKNOWN
    assert item.wan_link_type == LinkInsightsWanLinkType.WIRED
    assert item.model_dump(by_alias=True)["trafficType"] == "VOICE"


@pytest.mark.parametrize("value", ["voice", "AUDIO", 0])
def test_details_item_refuses_a_traffic_type_that_is_not_a_name(value: object) -> None:
    with pytest.raises(ValidationError):
        DegradationDetailItem.model_validate({"trafficType": value})


@pytest.mark.parametrize(
    "model", [DegradationDetailItem, LinkFlapSummaryItem, DegradationSummaryItem]
)
@pytest.mark.parametrize("key", ["wanLinkMode", "wanLinkType"])
def test_items_refuse_a_wan_link_value_outside_its_enum(
    model: type[BaseModel], key: str
) -> None:
    with pytest.raises(ValidationError):
        model.model_validate({key: "SATELLITE"})


def test_details_item_schema_lists_traffic_type_names() -> None:
    names = {"type": "string", "enum": ["VOICE", "VIDEO", "TRANSACTIONAL"]}
    schema = DegradationDetailItem.model_json_schema()
    assert schema["$defs"]["TrafficTypeName"] == names
    adapter = TypeAdapter[TrafficType](TrafficTypeName)
    assert adapter.json_schema(mode="serialization") == names
