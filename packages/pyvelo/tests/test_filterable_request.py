from typing import ClassVar

import pytest
from pydantic import MISSING, ValidationError
from pyvelo.client import schemas
from pyvelo.client.filters.request import FilterableRequest
from pyvelo.client.filters.spec import Field, FilterSpec, Text, server
from pyvelo.client.filters.wire import EVENTS_WIRE, CheckedSortItem
from pyvelo.client.schemas.event import GetEnterpriseAlertsList
from pyvelo.core import ApiFilterTree
from subclasses import import_all, subclasses


def test_a_filterable_request_without_a_filters_field_is_refused() -> None:
    with pytest.raises(TypeError, match="no request field to travel in"):

        class _NoFilters(FilterableRequest):  # pyright: ignore[reportUnusedClass]
            filterable: ClassVar[FilterSpec[ApiFilterTree]] = FilterSpec(
                (Field("a", Text, server("a")),), EVENTS_WIRE
            )


def test_a_sortable_request_without_a_sort_by_field_is_refused() -> None:
    with pytest.raises(TypeError, match="sort keys would never reach the VCO"):

        class _NoSort(FilterableRequest):  # pyright: ignore[reportUnusedClass]
            filters: ApiFilterTree | MISSING = MISSING
            filterable: ClassVar[FilterSpec[ApiFilterTree]] = FilterSpec(
                (Field("a", Text, server("a"), sort="server"),),
                EVENTS_WIRE,
                sort_item=CheckedSortItem.of,
            )


def test_every_filterable_request_refuses_unknown_keys() -> None:
    walked = import_all(schemas)
    assert {
        f"pyvelo.client.schemas.{name}"
        for name in ("enterprise", "monitoring", "metrics", "event")
    } <= set(walked)
    loose = sorted(
        cls.__name__
        for cls in subclasses(FilterableRequest)
        if cls.__module__.startswith("pyvelo.")
        and cls.model_config.get("extra") != "forbid"
    )
    assert loose == []


def test_an_unknown_key_on_a_filterable_request_is_refused() -> None:
    with pytest.raises(ValidationError, match=r"quick_search|quickSearch"):
        GetEnterpriseAlertsList.model_validate(
            {"interval": {"start": "2026-12-01T00:00:00Z"}, "quickSearch": "x"}
        )
