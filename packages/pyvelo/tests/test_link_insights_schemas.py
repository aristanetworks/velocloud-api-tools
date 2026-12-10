import json
from typing import Any, cast

import pytest
from pydantic import BaseModel, ValidationError
from pyvelo.client.schemas import GetEnterpriseEdgesItem
from pyvelo.client.schemas.monitoring import (
    DegradationDetailItem,
    GetLinkDegradationDetails,
    GetLinkDegradationDetailsResult,
    GetLinkDegradationSummary,
    GetLinkDegradationSummaryResult,
    GetLinkFlapSummary,
    GetLinkFlapSummaryResult,
    GetLinkInsightsOverview,
    GetLinkInsightsOverviewResult,
    LinkFlapSummaryItem,
)
from pyvelo.core import PaginatedResult

from ._link_insights_replay import DATA_DIR, Replay, recording
from ._type_support import MockVcoClientFactory

_INTERVAL = {"start": "2026-08-01T00:00:00Z", "end": "2026-08-02T00:00:00Z"}
_UPTIME_FILTER = {
    "and": [{"field": "uptimePct", "operator": "greaterThan", "value": 90}]
}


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


def _missing_paths(raw: Any, dumped: Any, path: str = "") -> list[str]:
    if isinstance(raw, dict):
        if not isinstance(dumped, dict):
            return [path]
        missing: list[str] = []
        for key, value in cast("dict[str, Any]", raw).items():
            where = f"{path}.{key}"
            if key not in dumped:
                missing.append(where)
            else:
                missing += _missing_paths(value, dumped[key], where)
        return missing
    if isinstance(raw, list):
        raw_items = cast("list[Any]", raw)
        dumped_items = cast("list[Any]", dumped) if isinstance(dumped, list) else None
        if dumped_items is None or len(dumped_items) != len(raw_items):
            return [path]
        missing = []
        for index, (item, dumped_item) in enumerate(
            zip(raw_items, dumped_items, strict=True)
        ):
            missing += _missing_paths(item, dumped_item, f"{path}[{index}]")
        return missing
    return []


@pytest.mark.parametrize(
    "name", sorted(path.stem for path in DATA_DIR.glob("*.json")), ids=str
)
def test_every_recording_parses_without_dropping_keys(name: str) -> None:
    raw = recording(name)
    model = _result_model(name).model_validate(raw)
    dumped = model.model_dump(by_alias=True, exclude_unset=True)

    assert _missing_paths(raw, dumped) == []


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


@pytest.mark.parametrize(
    ("request_type", "params"),
    [
        (GetLinkInsightsOverview, {}),
        (GetLinkDegradationSummary, {"viewBy": "link"}),
    ],
)
def test_overview_and_summary_accept_metric_filters(
    request_type: type[BaseModel], params: dict[str, Any]
) -> None:
    request = request_type.model_validate(
        {"interval": _INTERVAL, "filters": _UPTIME_FILTER, **params}
    )

    assert "uptimePct" in request.model_dump_json(by_alias=True)


def test_flap_summary_refuses_metric_filters() -> None:
    with pytest.raises(ValidationError, match="uptimePct"):
        _ = GetLinkFlapSummary.model_validate(
            {"interval": _INTERVAL, "viewBy": "link", "filters": _UPTIME_FILTER}
        )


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
        async for page in client.portal_paginated(
            "monitoring/getLinkDegradationDetails", request, DegradationDetailItem
        )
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
