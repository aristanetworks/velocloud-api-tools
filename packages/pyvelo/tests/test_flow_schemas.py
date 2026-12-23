import datetime as dt
from typing import Any

import pytest
from pydantic import MISSING, BaseModel
from pyvelo.client.endpoints import (
    Call,
    CountedRead,
    FilteredCall,
    FilteredList,
    ListCall,
    PagedRead,
    RootCall,
    SortedList,
)
from pyvelo.client.enums.metrics import BasicMetricViewBy
from pyvelo.client.protocol import group_types
from pyvelo.client.schemas.metrics import (
    EdgeAppMetricsItem,
    EdgeDeviceMetricsItem,
    GetEnterpriseFlowMetrics,
)

from ._replay import (
    missing_paths,
    recording_document,
    recording_names,
)

_FOLDER = "flows_events"
_SKIPPED = {"edges", "segments", "applications", "identifiable_apps_ent"}
_EMPTY_IS_ABSENT = {"enterpriseUsername", "edgeName", "segmentName", "edgeId"}
_INTERVAL = {"start": "2026-12-03T06:00:00Z", "end": "2026-12-10T06:00:00Z"}


def _method_results() -> dict[str, list[tuple[str, type[BaseModel]]]]:
    found: dict[str, list[tuple[str, type[BaseModel]]]] = {}
    declared = [
        (name, value)
        for _, group in group_types()
        for name, value in vars(group).items()
    ]
    for _, value in sorted(declared, key=lambda pair: pair[0].startswith("_")):
        read = _read(value)
        if read is None:
            continue
        method, shape, result = read
        if isinstance(result, type) and issubclass(result, BaseModel):
            found.setdefault(method, []).append((shape, result))
    return found


def _read(value: object) -> tuple[str, str, object] | None:
    if isinstance(value, (PagedRead, CountedRead)):
        return value.method, "data", value.item
    if isinstance(value, (ListCall, FilteredList, SortedList)):
        return value.method, "list", value.item
    if isinstance(value, RootCall):
        return value.method, "portal", value.result.model_fields["root"].annotation
    if isinstance(value, (Call, FilteredCall)) and not (
        isinstance(value, Call) and value.empty is not None
    ):
        return value.method, "portal", value.result
    return None


def _result(name: str) -> Any:
    return recording_document(name, _FOLDER)["result"]


def _dump(model: BaseModel) -> dict[str, Any]:
    return model.model_dump(mode="json", by_alias=True, exclude_unset=True)


def _is_count_only(result: Any) -> bool:
    return isinstance(result, dict) and "count" in result and "data" not in result


def patch_validated(name: str) -> tuple[Any, Any]:
    document = recording_document(name, _FOLDER)
    result = document["result"]
    kind, model = next(
        (kind, model)
        for kind, model in _method_results()[document["method"]]
        if (set(model.model_fields) == {"count"}) == _is_count_only(result)
    )
    if kind == "list":
        return result, [_dump(model.model_validate(item)) for item in result]
    if kind == "data":
        raw = [
            {
                key: value
                for key, value in item.items()
                if not (key in _EMPTY_IS_ABSENT and value in ("", 0))
            }
            for item in result["data"]
        ]
        return raw, [_dump(model.model_validate(item)) for item in result["data"]]
    return result, _dump(model.model_validate(result))


def _checked_names() -> list[str]:
    names: list[str] = []
    for name in recording_names(_FOLDER):
        if name in _SKIPPED:
            continue
        result = _result(name)
        if "__error__" in result:
            continue
        names.append(name)
    return names


@pytest.mark.parametrize("name", _checked_names(), ids=str)
def test_every_flow_recording_parses_without_dropping_keys(name: str) -> None:
    raw, dumped = patch_validated(name)

    assert missing_paths(raw, dumped) == []


def test_every_checked_recording_has_a_result_model() -> None:
    methods = _method_results()
    unmapped = {
        recording_document(name, _FOLDER)["method"]
        for name in _checked_names()
        if recording_document(name, _FOLDER)["method"] not in methods
    }

    assert unmapped == set()


def test_synthetic_other_keeps_count_and_metrics() -> None:
    last = _result("e1_m_app_limit1")[-1]

    item = EdgeAppMetricsItem.model_validate(last)

    assert item.name == "other"
    assert item.count == last["count"]
    assert item.metrics is not MISSING
    assert item.metrics["bytesRx"] == last["metrics"]["bytesRx"]


@pytest.mark.parametrize(
    "view_by",
    [
        "destPort",
        "category",
        "destIp",
        "destDomain",
        "sourceMac",
        "linkId",
        "segmentId",
    ],
)
def test_enterprise_view_by_accepts_the_new_views(view_by: str) -> None:
    request = GetEnterpriseFlowMetrics.model_validate(
        {"interval": _INTERVAL, "viewBy": view_by}
    )

    assert request.view_by == BasicMetricViewBy(view_by)


def test_device_info_times_are_utc() -> None:
    row = _result("e1_m_device")[0]

    item = EdgeDeviceMetricsItem.model_validate(row)

    assert item.info is not MISSING
    assert item.info.created is not MISSING
    assert item.info.created.utcoffset() == dt.timedelta(0)
