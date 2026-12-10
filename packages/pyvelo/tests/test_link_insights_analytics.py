import pytest
from pyvelo.analytics._insights_ids import (
    ID_FILTER_FIELDS,
    ResolvedIds,
    load_ids,
    needs_ids,
    vco_filters,
)
from pyvelo.analytics.analytics import Analytics
from pyvelo.core.base import ApiFilter, ApiFilters, ApiFiltersAnd, ApiFiltersOr

from ._link_insights_replay import Replay
from ._type_support import MockVcoClientFactory

EDGE_ID = 101
EDGE_LOGICAL = "e0000004-0004-4000-8000-000000000004"
LINK_ID = 501
LINK_INTERNAL = "00000003-0004-4000-8000-000000000004"
ZERO_UUID = "00000000-0000-0000-0000-000000000000"


def _cond(field: str, operator: str, value: object) -> ApiFilter:
    return ApiFilter.model_validate(
        {"field": field, "operator": operator, "value": value}
    )


def _flat(filters: ApiFilters | None) -> list[tuple[str, str, object]]:
    assert isinstance(filters, ApiFiltersAnd | ApiFiltersOr)
    items = filters.and_ if isinstance(filters, ApiFiltersAnd) else filters.or_
    return [(f.field, f.operator, f.value) for f in items]


async def _ids(mock_vco_client: MockVcoClientFactory) -> ResolvedIds:
    replay = Replay({"enterprise/getEnterpriseEdges": "edges"})
    client = await mock_vco_client(replay.handler)
    return await load_ids(client, None)


async def test_load_ids_once_per_analytics(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    replay = Replay({"enterprise/getEnterpriseEdges": "edges"})
    analytics = Analytics(await mock_vco_client(replay.handler))
    first = await analytics._ids()  # pyright: ignore[reportPrivateUsage]
    second = await analytics._ids()  # pyright: ignore[reportPrivateUsage]
    assert first is second
    methods = [body["method"] for body in replay.requests]
    assert methods == ["enterprise/getEnterpriseEdges"] * 2


async def test_vco_filters_translate_ids(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    ids = await _ids(mock_vco_client)
    filters = ApiFiltersAnd(
        and_=[
            _cond("edgeId", "is", [float(EDGE_ID)]),
            _cond("linkId", "in", [float(LINK_ID)]),
            _cond("isp", "is", ["isp-a"]),
            _cond("trafficType", "is", "VOICE"),
        ]
    )
    assert _flat(vco_filters(filters, ids)) == [
        ("edgeLogicalId", "in", [EDGE_LOGICAL]),
        ("linkLogicalId", "in", [LINK_INTERNAL]),
        ("isp", "in", ["isp-a"]),
        ("trafficType", "is", "VOICE"),
    ]


async def test_vco_filters_scalar_ids_and_not(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    ids = await _ids(mock_vco_client)
    filters = ApiFiltersAnd(
        and_=[
            _cond("edgeId", "isNot", float(EDGE_ID)),
            _cond("linkId", "isNot", [LINK_ID, LINK_ID]),
        ]
    )
    assert _flat(vco_filters(filters, ids)) == [
        ("edgeLogicalId", "isNot", EDGE_LOGICAL),
        ("linkLogicalId", "notIn", [LINK_INTERNAL, LINK_INTERNAL]),
    ]


async def test_vco_filters_inside_or(mock_vco_client: MockVcoClientFactory) -> None:
    ids = await _ids(mock_vco_client)
    filters = ApiFiltersOr(
        or_=[_cond("edgeId", "is", float(EDGE_ID)), _cond("isp", "is", "isp-a")]
    )
    result = vco_filters(filters, ids)
    assert isinstance(result, ApiFiltersOr)
    assert _flat(result) == [
        ("edgeLogicalId", "is", EDGE_LOGICAL),
        ("isp", "is", "isp-a"),
    ]


async def test_vco_filters_bare(mock_vco_client: MockVcoClientFactory) -> None:
    ids = await _ids(mock_vco_client)
    result = vco_filters(_cond("edgeId", "is", EDGE_ID), ids)
    assert isinstance(result, ApiFilter)
    assert (result.field, result.operator, result.value) == (
        "edgeLogicalId",
        "is",
        EDGE_LOGICAL,
    )


def test_vco_filters_list_rewrite_needs_no_ids() -> None:
    filters = ApiFiltersAnd(
        and_=[_cond("isp", "isNot", ["a", "b"]), _cond("trafficType", "is", "VOICE")]
    )
    assert _flat(vco_filters(filters, None)) == [
        ("isp", "notIn", ["a", "b"]),
        ("trafficType", "is", "VOICE"),
    ]
    assert vco_filters(None, None) is None


def test_vco_filters_leave_the_caller_filter_alone() -> None:
    filters = ApiFiltersAnd(and_=[_cond("isp", "is", ["a"])])
    _ = vco_filters(filters, None)
    assert _flat(filters) == [("isp", "is", ["a"])]


async def test_vco_filters_refusals(mock_vco_client: MockVcoClientFactory) -> None:
    ids = await _ids(mock_vco_client)
    cases = [
        (
            _cond("edgeId", "is", 1.5),
            "filters: edgeId 1.5 is not an integer ID",
        ),
        (
            _cond("linkId", "in", [float(LINK_ID), 2.5]),
            "filters: linkId 2.5 is not an integer ID",
        ),
        (
            _cond("edgeId", "is", 999),
            "filters: no edge has id 999 in this enterprise",
        ),
        (
            _cond("linkId", "is", 999),
            "filters: no link has id 999 in this enterprise",
        ),
        (
            _cond("edgeId", "contains", 1),
            "filters: edgeId and linkId take is, isNot, in or notIn, not contains",
        ),
    ]
    for condition, message in cases:
        with pytest.raises(ValueError, match=r"^filters: ") as raised:
            _ = vco_filters(condition, ids)
        assert str(raised.value) == message


def test_vco_filters_id_without_ids_is_refused() -> None:
    with pytest.raises(ValueError, match="edgeId"):
        _ = vco_filters(_cond("edgeId", "is", 1), None)


def test_needs_ids() -> None:
    assert {"edgeId", "linkId"} == ID_FILTER_FIELDS
    assert not needs_ids(None)
    assert not needs_ids(_cond("isp", "is", "a"))
    assert needs_ids(_cond("linkId", "is", 1))
    assert needs_ids(
        ApiFiltersAnd(and_=[_cond("isp", "is", "a"), _cond("edgeId", "is", 1)])
    )
    assert needs_ids(ApiFiltersOr(or_=[_cond("edgeId", "is", 1)]))
    assert not needs_ids(ApiFiltersAnd(and_=[_cond("isp", "is", "a")]))


async def test_resolved_ids_answer_none_for_unknown_and_zero_uuid(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    ids = await _ids(mock_vco_client)
    edge = ids.edge(EDGE_LOGICAL)
    assert edge is not None
    assert edge.id == EDGE_ID
    link = ids.link(LINK_INTERNAL)
    assert link is not None
    assert link.id == LINK_ID
    unknown = "ffffffff-ffff-4fff-8fff-ffffffffffff"
    for text in (unknown, ZERO_UUID, "not-a-uuid", ""):
        assert ids.edge(text) is None
        assert ids.link(text) is None
