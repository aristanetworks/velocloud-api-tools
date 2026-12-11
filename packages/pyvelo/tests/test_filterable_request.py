from typing import ClassVar

import pytest
from pydantic import MISSING
from pyvelo.client.filters.request import FilterableRequest
from pyvelo.client.filters.spec import Field, FilterSpec, Text, server
from pyvelo.client.filters.wire import EVENTS_WIRE, CheckedSortItem
from pyvelo.core import ApiFilterTree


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
