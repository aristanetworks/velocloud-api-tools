from ipaddress import IPv4Network
from typing import Final

import pytest
from put_context import desired_at, names_at
from pydantic import ValidationError
from pyvelo.client.models.enterprise.object_group import AddressRuleType
from pyvelo.core.json import Json
from pyvelo.manage.bindings.address_group_put import (
    put_address_group_domains,
    put_address_group_prefixes,
)
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.resources_get import (
    address_group_domains,
    address_group_prefixes,
)
from pyvelo.manage.model import AddressGroup
from pyvelo.manage.read import read_object_group

STAGE: Final = "16-rules"
LABEL: Final = "address group 'g'"
NOT_CONTIGUOUS: Final = "a non-contiguous mask is not a supported form"


def address(ip: str, rule_type: AddressRuleType, mask: str) -> dict[str, Json]:
    return {"ip": ip, "rule_type": rule_type, "mask": mask}


EXACT: Final = address("10.62.3.7", "exact", "255.255.255.255")
PREFIX: Final = address("10.62.1.0", "prefix", "255.255.255.0")
DOMAIN: Final[dict[str, Json]] = {"domain": "Mixed.Example.net"}


def group(*data: Json) -> dict[str, Json]:
    return {"name": "g", "data": list(data)}


def nets(*texts: str) -> tuple[IPv4Network, ...]:
    return tuple(IPv4Network(t) for t in texts)


@pytest.mark.parametrize(
    ("entry", "prefix"),
    [
        (PREFIX, "10.62.1.0/24"),
        (address("10.62.2.0", "wildcard", "255.255.255.0"), "10.62.2.0/24"),
        (EXACT, "10.62.3.7/32"),
        (address("10.62.4.0", "netmask", "255.255.255.0"), "10.62.4.0/24"),
        (address("10.62.3.0", "exact", "255.255.255.0"), "10.62.3.0/24"),
        (address("10.62.1.5", "prefix", "255.255.255.0"), "10.62.1.0/24"),
        (address("10.62.6.9", "exact", "255.255.0.0"), "10.62.0.0/16"),
    ],
)
def test_each_stored_address_form_reads_as_its_prefix(
    entry: dict[str, Json], prefix: str
) -> None:
    assert address_group_prefixes(group(entry)) == nets(prefix)


@pytest.mark.parametrize(
    ("entry", "reason"),
    [
        (address("10.62.5.0", "wildcard", "255.255.0.255"), NOT_CONTIGUOUS),
        (address("10.62.5.0", "wildcard", "0.0.0.255"), NOT_CONTIGUOUS),
        (address("fd00::", "prefix", "64"), "fd00:: is no IPv4 address"),
        (
            address("10.62.5.0", "prefix", "33"),
            "33 is no IPv4 netmask or prefix length",
        ),
        ({**PREFIX, "name": "x"}, "name: Extra inputs are not permitted"),
    ],
)
def test_an_address_that_is_no_prefix_holds_the_prefixes(
    entry: dict[str, Json], reason: str
) -> None:
    row = group(entry, DOMAIN)
    at = f"{LABEL} entry {entry['ip']}/{entry['mask']}"
    assert address_group_prefixes(row) == Unrepresentable(f"{at}: {reason}")
    assert address_group_domains(row) == ("Mixed.Example.net",)


TWO_AS_ONE: Final = (
    address("10.62.1.5", "prefix", "255.255.255.0"),
    address("10.62.1.6", "exact", "255.255.255.0"),
    EXACT,
)


def test_entries_reading_as_one_prefix_read_as_it_once() -> None:
    observation = read_object_group("AddressGroup", group(*TWO_AS_ONE), names_at(STAGE))
    assert observation.held == {}
    assert isinstance(observation.value, AddressGroup)
    assert observation.value.prefixes == nets("10.62.1.0/24", "10.62.3.7/32")


def test_entries_reading_as_one_prefix_are_kept_while_the_prefixes_are_unchanged() -> (
    None
):
    row = group(*TWO_AS_ONE, DOMAIN)
    value = nets("10.62.1.0/24", "10.62.3.7/32")
    assert put_address_group_prefixes(row, value, desired_at(STAGE)) == row


def test_a_prefixes_change_writes_entries_reading_as_one_prefix_once() -> None:
    row = group(*TWO_AS_ONE)
    written = put_address_group_prefixes(row, nets("10.62.1.0/24"), desired_at(STAGE))
    assert written == group(address("10.62.1.0", "prefix", "255.255.255.0"))


def test_an_entry_that_is_no_object_holds_the_prefixes() -> None:
    assert address_group_prefixes(group(7)) == Unrepresentable(
        f"{LABEL} entry 7: not an object"
    )


def test_a_domain_entry_with_other_keys_holds_the_domains() -> None:
    row = group(PREFIX, {"domain": "example.com", "ip": "10.0.0.0"})
    assert address_group_domains(row) == Unrepresentable(
        f'{LABEL} entry "example.com": ip: Extra inputs are not permitted'
    )


def test_a_domain_only_group_reads_no_prefixes_and_keeps_case() -> None:
    observation = read_object_group(
        "AddressGroup", group(DOMAIN, {"domain": "example.com"}), names_at(STAGE)
    )
    assert observation.held == {}
    assert isinstance(observation.value, AddressGroup)
    assert observation.value.prefixes == ()
    assert observation.value.domains == ("Mixed.Example.net", "example.com")


def test_a_mixed_group_reads_both() -> None:
    observation = read_object_group(
        "AddressGroup", group(EXACT, DOMAIN, PREFIX), names_at(STAGE)
    )
    assert observation.held == {}
    assert isinstance(observation.value, AddressGroup)
    assert observation.value.prefixes == nets("10.62.1.0/24", "10.62.3.7/32")
    assert observation.value.domains == ("Mixed.Example.net",)


def test_a_wildcard_domain_read_from_the_vco_is_held() -> None:
    observation = read_object_group(
        "AddressGroup", group(PREFIX, {"domain": "*.example.org"}), names_at(STAGE)
    )
    assert list(observation.held) == [("domains",)]


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({}, "the group is empty; list prefixes or domains"),
        ({"domains": ["*.example.org"]}, "is no host name"),
        ({"domains": ["localhost"]}, "is no host name"),
        ({"domains": ["-a.example.com"]}, "is no host name"),
        ({"domains": ["a-.example.com"]}, "is no host name"),
        ({"domains": ["10.0.0.1"]}, "is an address; list it under prefixes"),
        ({"domains": [f"{'a' * 64}.example.com"]}, "is no host name"),
        ({"domains": [f"{'a.' * 123}examples"]}, "is no host name"),
        (
            {"domains": ["Example.com", "example.com"]},
            "Example.com, example.com name one host",
        ),
    ],
)
def test_the_model_refuses(fields: dict[str, object], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        _ = AddressGroup.model_validate({"kind": "AddressGroup", "name": "g", **fields})


@pytest.mark.parametrize("domain", [f"{'a' * 63}.example.com", f"{'a.' * 123}example"])
def test_the_model_takes_a_host_name_at_the_dns_length_limits(domain: str) -> None:
    parsed = AddressGroup.model_validate(
        {"kind": "AddressGroup", "name": "g", "domains": [domain]}
    )
    assert parsed.domains == (domain,)


def test_an_exact_entry_is_no_drift_against_its_host_prefix() -> None:
    row = group(EXACT, DOMAIN)
    written = put_address_group_prefixes(row, nets("10.62.3.7/32"), desired_at(STAGE))
    assert written == row


@pytest.mark.parametrize(
    ("entry", "prefix"),
    [
        (address("10.62.1.5", "prefix", "255.255.255.0"), "10.62.1.0/24"),
        (address("10.62.3.0", "exact", "255.255.255.0"), "10.62.3.0/24"),
    ],
)
def test_an_unchanged_normalized_entry_is_kept_as_stored(
    entry: dict[str, Json], prefix: str
) -> None:
    row = group(entry, DOMAIN)
    ctx = desired_at(STAGE)
    assert put_address_group_prefixes(row, nets(prefix), ctx) == row
    written = put_address_group_domains(row, ("example.com",), ctx)
    assert written == group(entry, {"domain": "example.com"})


def test_a_prefixes_change_sends_a_normalized_entry_as_its_network() -> None:
    row = group(address("10.62.1.5", "exact", "255.255.255.0"))
    value = nets("10.62.1.0/24", "10.1.0.0/16")
    written = put_address_group_prefixes(row, value, desired_at(STAGE))
    assert written == group(
        address("10.1.0.0", "prefix", "255.255.0.0"),
        address("10.62.1.0", "prefix", "255.255.255.0"),
    )


def test_a_domains_change_keeps_the_exact_entry_as_stored() -> None:
    row = group(DOMAIN, EXACT)
    written = put_address_group_domains(row, ("example.com",), desired_at(STAGE))
    assert written == group(EXACT, {"domain": "example.com"})


def test_a_prefixes_change_writes_prefixes_first_and_keeps_the_domain_rows() -> None:
    row = group(DOMAIN, EXACT)
    value = nets("10.62.3.7/32", "10.1.0.0/16")
    written = put_address_group_prefixes(row, value, desired_at(STAGE))
    assert written == group(
        {"ip": "10.1.0.0", "mask": "255.255.0.0", "rule_type": "prefix"},
        {"ip": "10.62.3.7", "mask": "255.255.255.255", "rule_type": "prefix"},
        DOMAIN,
    )
