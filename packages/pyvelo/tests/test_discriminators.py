"""Tests for the public discriminated-union model types."""

import pytest
from pydantic import TypeAdapter, ValidationError
from pyvelo.client.enums.edge import EdgeState
from pyvelo.client.models.configuration.device_settings.segment import (
    NsdEdgeRoute,
    NsdVcgRoute,
    SegmentRoutes,
)
from pyvelo.client.models.enterprise.object_group import (
    AddressGroupEntry,
    DomainAddressEntry,
    IcmpPortEntry,
    IpAddressEntry,
    PortGroupEntry,
    TcpUdpPortEntry,
)
from pyvelo.client.models.enterprise.service_data import TacacsServiceData
from pyvelo.client.schemas.edge_filters import (
    EdgeActivationStateFilter,
    EdgeDateNullFilter,
    EdgeDateValueFilter,
    EdgeFilters,
    EdgeFiltersAnd,
    EdgeFiltersOr,
    EdgeHaStateFilter,
    EdgeStateFilter,
    EdgeStringNullFilter,
    EdgeStringValueFilter,
)
from pyvelo.client.schemas.enterprise import AnyEnterpriseService, TacacsService
from pyvelo.core.base import ApiFilter, ApiFilters, ApiFiltersAnd, ApiFiltersOr


class TestApiFilters:
    @pytest.mark.parametrize(
        ("payload", "expected_type"),
        [
            (
                {"and": [{"field": "x", "operator": "is", "value": "1"}]},
                ApiFiltersAnd,
            ),
            (
                {"and_": [{"field": "x", "operator": "is", "value": "1"}]},
                ApiFiltersAnd,
            ),
            (
                {"or": [{"field": "x", "operator": "is", "value": "1"}]},
                ApiFiltersOr,
            ),
            (
                {"or_": [{"field": "x", "operator": "is", "value": "1"}]},
                ApiFiltersOr,
            ),
            ({"field": "name", "operator": "is", "value": "test"}, ApiFilter),
        ],
    )
    def test_payload_selects_variant(
        self, payload: object, expected_type: type
    ) -> None:
        result = TypeAdapter(ApiFilters).validate_python(payload)
        assert isinstance(result, expected_type)

    def test_non_filter_payload_is_rejected(self) -> None:
        with pytest.raises(ValidationError):
            _ = TypeAdapter(ApiFilters).validate_python("not a filter")


class TestAddressGroupEntry:
    def test_parse_ip_entry(self) -> None:
        result = TypeAdapter(AddressGroupEntry).validate_python(
            {
                "entry_type": "ip",
                "ip": "10.0.0.0",
                "rule_type": "prefix",
                "mask": "255.255.255.0",
            }
        )
        assert isinstance(result, IpAddressEntry)

    def test_parse_domain_entry(self) -> None:
        result = TypeAdapter(AddressGroupEntry).validate_python(
            {"entry_type": "domain", "domain": "example.com"}
        )
        assert isinstance(result, DomainAddressEntry)

    def test_domain_takes_precedence_when_both_shapes_are_present(self) -> None:
        result = TypeAdapter(AddressGroupEntry).validate_python(
            {"domain": "example.com", "ip": "10.0.0.1"}
        )
        assert isinstance(result, DomainAddressEntry)

    def test_existing_model_instance_is_accepted(self) -> None:
        entry = DomainAddressEntry(domain="example.com")
        assert TypeAdapter(AddressGroupEntry).validate_python(entry) is entry


class TestPortGroupEntry:
    def test_parse_port_entry(self) -> None:
        result = TypeAdapter(PortGroupEntry).validate_python(
            {"entry_type": "port", "proto": 6, "port_low": 80, "port_high": 443}
        )
        assert isinstance(result, TcpUdpPortEntry)

    def test_parse_icmp_entry(self) -> None:
        result = TypeAdapter(PortGroupEntry).validate_python(
            {
                "entry_type": "icmp",
                "proto": 1,
                "type": 8,
                "code_low": 0,
                "code_high": 0,
            }
        )
        assert isinstance(result, IcmpPortEntry)

    def test_existing_model_instance_is_accepted(self) -> None:
        entry = TcpUdpPortEntry(proto=6, port_low=80, port_high=443)
        assert TypeAdapter(PortGroupEntry).validate_python(entry) is entry


class TestEdgeFilterUnions:
    @pytest.mark.parametrize(
        ("payload", "expected_type"),
        [
            (
                {"field": "activationState", "operator": "is", "value": "ACTIVATED"},
                EdgeActivationStateFilter,
            ),
            (
                {"field": "edgeState", "operator": "is", "value": "CONNECTED"},
                EdgeStateFilter,
            ),
            (
                {"field": "haState", "operator": "is", "value": "FAILED"},
                EdgeHaStateFilter,
            ),
            (
                {"field": "name", "operator": "contains", "value": "dc"},
                EdgeStringValueFilter,
            ),
            (
                {"field": "name", "operator": "isNull"},
                EdgeStringNullFilter,
            ),
            (
                {"field": "created", "operator": "is", "value": "2024-01-01"},
                EdgeDateValueFilter,
            ),
            (
                {"field": "created", "operator": "isNull"},
                EdgeDateNullFilter,
            ),
            (
                {"fieldName": "edgeState", "operator": "is", "value": "CONNECTED"},
                EdgeStateFilter,
            ),
        ],
    )
    def test_edge_field_selects_variant(
        self, payload: object, expected_type: type
    ) -> None:
        result = TypeAdapter(EdgeFilters).validate_python(payload)
        assert isinstance(result, expected_type)

    def test_groups_and_bare_filters_are_accepted(self) -> None:
        adapter = TypeAdapter(EdgeFilters)
        and_group = adapter.validate_python(
            {"and": [{"field": "edgeState", "operator": "is", "value": "CONNECTED"}]}
        )
        or_group = adapter.validate_python(
            {
                "or": [
                    {"field": "name", "operator": "is", "value": "Branch"},
                    {"field": "created", "operator": "isNull"},
                ]
            }
        )
        assert isinstance(and_group, EdgeFiltersAnd)
        assert isinstance(or_group, EdgeFiltersOr)

    def test_bare_filter_instance_is_accepted(self) -> None:
        edge_state = EdgeStateFilter(
            field="edgeState", operator="is", value=EdgeState.CONNECTED
        )
        result = TypeAdapter(EdgeFilters).validate_python(edge_state)
        assert result is edge_state


_NSD_ROUTE = {
    "nsdLogicalId": "3f2a0000-0000-4000-8000-000000000001",
    "cidrIp": "10.0.0.0",
    "cidrPrefix": "24",
    "netMask": "255.255.255.0",
    "destination": "10.0.0.0",
    "nextHop": ["10.0.0.1"],
    "gatewayLogicalId": "3f2a0000-0000-4000-8000-000000000002",
}


@pytest.mark.parametrize(
    ("stated", "expected"),
    [
        ({"nsdType": "nvsViaEdgeService"}, NsdEdgeRoute),
        ({"nsdType": "dataCenter"}, NsdVcgRoute),
        ({}, NsdVcgRoute),
    ],
)
def test_a_stated_nsd_type_picks_the_route_over_its_keys(
    stated: dict[str, str], expected: type
) -> None:
    routes = SegmentRoutes.model_validate({"nsd": [{**_NSD_ROUTE, **stated}]})
    assert type(routes.nsd[0]) is expected


def test_a_port_entry_without_a_protocol_takes_the_old_defaults() -> None:
    port = TypeAdapter(PortGroupEntry).validate_python(
        {"port_low": 80, "port_high": 80}
    )
    icmp = TypeAdapter(PortGroupEntry).validate_python({"type": 8})
    assert (type(port), port.proto) == (TcpUdpPortEntry, 6)
    assert (type(icmp), icmp.proto) == (IcmpPortEntry, 1)


def test_a_tacacs_service_row_reads_into_the_tacacs_model() -> None:
    row = {
        "id": 1,
        "logicalId": "4b8e8f8a-0000-4000-8000-000000000001",
        "created": "2024-01-01T00:00:00.000Z",
        "name": "tac-1",
        "type": "tacacs",
        "data": {
            "type": "Tacacs",
            "sharedSecret": "s",
            "servers": [{"server": "10.0.0.6", "port": 49}],
        },
    }
    found = TypeAdapter(AnyEnterpriseService).validate_python(row)
    assert isinstance(found, TacacsService)
    assert isinstance(found.data, TacacsServiceData)
