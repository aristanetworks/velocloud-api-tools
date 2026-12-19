import importlib
import pkgutil
from typing import TYPE_CHECKING, Any

import pytest
from pydantic import BaseModel
from pyvelo.client import schemas
from pyvelo.client.schemas.enterprise import GetEnterpriseEdgeList, GetEnterpriseEdges
from pyvelo.client.schemas.event import (
    EnterpriseEventCount,
    GetEnterpriseEvents,
    GetOperatorEventsList,
    GetProxyEventsList,
)
from pyvelo.client.schemas.metrics import GetEdgeFlowVisibilityMetrics
from pyvelo.client.schemas.monitoring import GetLinkDegradationDetails
from pyvelo.client.schemas.software_update import (
    GetFirmwareUpdatesList,
    GetSoftwareUpdatesList,
)

if TYPE_CHECKING:
    from pyvelo.client.filters.spec import FilterSpec


def _quick_search_request_types() -> list[type[BaseModel]]:
    found: dict[type[BaseModel], None] = {}
    for module_info in pkgutil.iter_modules(schemas.__path__, f"{schemas.__name__}."):
        module = importlib.import_module(module_info.name)
        for value in vars(module).values():
            if not (isinstance(value, type) and issubclass(value, BaseModel)):
                continue
            spec: FilterSpec[Any] | None = getattr(value, "filterable", None)
            if spec is not None and spec.quick_search is not None:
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


_UPDATE_FIELDS = (
    "name",
    "version",
    "build_number",
    "device_family",
    "bastion_state",
    "file_name",
)
_ENTERPRISE_EVENT_FIELDS = (
    "event",
    "severity",
    "username",
    "detail",
    "segment_name",
    "message",
    "edge_name",
)
_SEARCHED_FIELDS: dict[type[BaseModel], tuple[str, ...]] = {
    GetEnterpriseEdges: (
        "name",
        "model_number",
        "build_number",
        "software_version",
        "serial_number",
        "logical_id",
    ),
    GetEnterpriseEdgeList: (
        "edge_name",
        "description",
        "build_number",
        "software_version",
        "factory_software_version",
        "factory_build_number",
        "platform_firmware_version",
        "platform_build_number",
        "modem_firmware_version",
        "modem_build_number",
        "serial_number",
        "ha_serial_number",
        "custom_info",
        "profile",
        "operator_profile",
        "analytics_mode",
    ),
    GetEnterpriseEvents: _ENTERPRISE_EVENT_FIELDS,
    EnterpriseEventCount: _ENTERPRISE_EVENT_FIELDS,
    GetOperatorEventsList: ("event", "gateway_name", "username", "severity", "message"),
    GetProxyEventsList: (
        "event",
        "severity",
        "enterprise_name",
        "username",
        "gateway_name",
        "message",
    ),
    GetEdgeFlowVisibilityMetrics: ("source_ip", "dest_ip", "dest_fqdn", "dest_domain"),
    GetLinkDegradationDetails: (
        "link_name",
        "edge_name",
        "interface",
        "link_ip_address",
        "isp",
        "wan_link_type",
        "wan_link_mode",
        "traffic_type",
    ),
    GetSoftwareUpdatesList: _UPDATE_FIELDS,
    GetFirmwareUpdatesList: (*_UPDATE_FIELDS, "update_type"),
}


def test_every_searchable_read_is_in_the_table() -> None:
    assert set(_SEARCHED_FIELDS) == set(QUICK_SEARCH_REQUESTS)


@pytest.mark.parametrize("request_type", _SEARCHED_FIELDS)
def test_each_read_searches_its_declared_fields(request_type: type[BaseModel]) -> None:
    spec: FilterSpec[Any] = getattr(request_type, "filterable")  # noqa: B009
    assert spec.quick_search is not None
    assert spec.quick_search.fields == _SEARCHED_FIELDS[request_type]


class TestPageSize:
    def test_page_no_larger_than_the_cap_or_the_method_allows(self) -> None:
        assert GetEnterpriseEdges.page_size_for(7) == 7
        assert GetEnterpriseEdges.page_size_for(10_000) == 2000
        assert GetEnterpriseEdges.page_size_for(None) == 2000
        assert GetEnterpriseEdges.page_size_for(0) == 1

    def test_flow_visibility_serves_larger_pages(self) -> None:
        assert GetEdgeFlowVisibilityMetrics.page_size_for(None) == 60_000
