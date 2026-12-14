from typing import ClassVar

import pytest
from pydantic import MISSING, ValidationError
from pyvelo.client import schemas
from pyvelo.client.filters.request import FilterableRequest
from pyvelo.client.filters.spec import Field, FilterSpec, Text, server
from pyvelo.client.filters.wire import EVENTS_WIRE, CheckedSortItem
from pyvelo.client.schemas.event import GetEnterpriseAlertsList
from pyvelo.client.schemas.metrics import (
    FIREWALL_WIRE,
    FirewallFilter,
    GetEdgeDeviceMetrics,
)
from pyvelo.core import ApiFilterTree
from pyvelo.core.filters import S
from subclasses import import_all, subclasses


def test_a_filterable_request_without_a_filters_field_is_refused() -> None:
    with pytest.raises(TypeError, match="no request field to travel in"):

        class _NoFilters(FilterableRequest):  # pyright: ignore[reportUnusedClass]
            filterable: ClassVar[FilterSpec[ApiFilterTree]] = FilterSpec(
                (Field("a", Text, server("a")),), EVENTS_WIRE
            )


def test_a_ranks_only_request_needs_no_filters_field() -> None:
    class _RanksOnly(FilterableRequest):
        filterable: ClassVar[FilterSpec[list[FirewallFilter]]] = FilterSpec(
            (), FIREWALL_WIRE, ranked=True, ranks={"a": "a"}, default_sort=(S.a.desc(),)
        )
        sort: str | MISSING = MISSING

    assert "filters" not in _RanksOnly.model_fields


def test_a_sortable_request_without_a_sort_by_field_is_refused() -> None:
    with pytest.raises(TypeError, match="sort keys would never reach the VCO"):

        class _NoSort(FilterableRequest):  # pyright: ignore[reportUnusedClass]
            filters: ApiFilterTree | MISSING = MISSING
            filterable: ClassVar[FilterSpec[ApiFilterTree]] = FilterSpec(
                (Field("a", Text, server("a"), sort="server"),),
                EVENTS_WIRE,
                sort_item=CheckedSortItem.of,
            )


def test_every_filterable_request_refuses_a_key_it_does_not_declare() -> None:
    walked = import_all(schemas)
    assert {
        f"pyvelo.client.schemas.{name}"
        for name in ("enterprise", "monitoring", "metrics", "event")
    } <= set(walked)
    found = [
        c for c in subclasses(FilterableRequest) if c.__module__.startswith("pyvelo.")
    ]
    assert {GetEdgeDeviceMetrics, GetEnterpriseAlertsList} <= set(found)
    for cls in found:
        with pytest.raises(
            ValidationError, match="notAKey: the request does not declare"
        ):
            cls.model_validate({"notAKey": 1})


def test_a_misspelt_key_is_refused_by_what_it_would_lose() -> None:
    with pytest.raises(
        ValidationError, match=r"quickSearch: .* never reach the VCO"
    ) as caught:
        GetEnterpriseAlertsList.model_validate(
            {"interval": {"start": "2026-12-01T00:00:00Z"}, "quickSearch": "x"}
        )
    assert caught.value.error_count() == 1


def test_a_key_given_by_its_attribute_name_is_known() -> None:
    request = GetEnterpriseAlertsList.model_validate(
        {"interval": {"start": "2026-12-01T00:00:00Z"}, "enterprise_id": 3}
    )
    assert request.enterprise_id == 3
