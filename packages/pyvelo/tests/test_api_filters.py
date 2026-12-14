import importlib
import pkgutil
from typing import Any, cast

import pytest
from pydantic import BaseModel
from pyvelo.client import schemas
from pyvelo.client.filters.spec import FilterSpec
from pyvelo.client.schemas.enterprise import GetEnterpriseEdges
from pyvelo.client.schemas.metrics import GetEdgeFlowVisibilityMetrics


def _quick_search_request_types() -> list[type[BaseModel]]:
    found: dict[type[BaseModel], None] = {}
    for module_info in pkgutil.iter_modules(schemas.__path__, f"{schemas.__name__}."):
        module = importlib.import_module(module_info.name)
        for value in vars(module).values():
            if not (isinstance(value, type) and issubclass(value, BaseModel)):
                continue
            spec = getattr(value, "filterable", None)
            if isinstance(spec, FilterSpec) and cast("Any", spec).quick_search:
                found[value] = None
    return list(found)


QUICK_SEARCH_REQUESTS = _quick_search_request_types()


def test_quick_search_requests_are_found() -> None:
    assert QUICK_SEARCH_REQUESTS


@pytest.mark.parametrize("request_type", QUICK_SEARCH_REQUESTS)
def test_quick_search_is_not_in_the_request_schema(
    request_type: type[BaseModel],
) -> None:
    properties = request_type.model_json_schema(by_alias=True)["properties"]

    assert "quickSearch" not in properties


class TestPageSize:
    def test_page_no_larger_than_the_cap_or_the_method_allows(self) -> None:
        assert GetEnterpriseEdges.page_size_for(7) == 7
        assert GetEnterpriseEdges.page_size_for(10_000) == 2000
        assert GetEnterpriseEdges.page_size_for(None) == 2000
        assert GetEnterpriseEdges.page_size_for(0) == 1

    def test_flow_visibility_serves_larger_pages(self) -> None:
        assert GetEdgeFlowVisibilityMetrics.page_size_for(None) == 60_000
