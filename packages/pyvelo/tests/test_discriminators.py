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
