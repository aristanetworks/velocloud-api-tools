"""Tests for the public discriminated-union model types."""

from pydantic import TypeAdapter
from pyvelo.client.models.enterprise.object_group import (
    AddressGroupEntry,
    DomainAddressEntry,
    IcmpPortEntry,
    IpAddressEntry,
    PortGroupEntry,
    TcpUdpPortEntry,
)
from pyvelo.client.models.enterprise.service_data import TacacsServiceData
from pyvelo.client.schemas.enterprise import AnyEnterpriseService, TacacsService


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
