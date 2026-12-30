import json
from collections.abc import Iterator
from typing import Final

import pytest
from lab_stages import LAB
from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.core.masking import is_secret, masked

_SECRET_SOUNDING: Final = (
    *("community", "credential", "key", "pass", "psk", "secret", "simpin", "token"),
)
_KNOWN_AS_NO_SECRET: Final = frozenset(
    {
        ("bypassGateway",),
        ("communityAdditive",),
        ("credentials",),
        ("macBypass",),
        ("orc", "community"),
        ("passive",),
        ("passiveInterface",),
        ("passwordUpdateRequired",),
        ("pskType",),
        ("tokenUuid",),
        ("uplinkCommunity",),
        ("vpnCredentials",),
    }
)


def _fields(value: Json, at: tuple[str, ...] = ()) -> Iterator[tuple[str, ...]]:
    if is_dict(value):
        for key, item in value.items():
            yield (*at, key)
            yield from _fields(item, (*at, key))
    elif is_list(value):
        for item in value:
            yield from _fields(item, at)


def test_each_recorded_field_that_sounds_like_a_secret_is_known_as_one_or_not() -> None:
    sounding = {
        field
        for path in LAB.rglob("*.json")
        for field in _fields(json.loads(path.read_text()))
        if any(word in field[-1].lower() for word in _SECRET_SOUNDING)
    }
    secrets = {field for field in sounding if is_secret(field)}
    others = {
        field for field in sounding if {field[-2:], field[-1:]} & _KNOWN_AS_NO_SECRET
    }
    assert ("ospf", "authPassphrase") in {field[-2:] for field in secrets}
    assert ("orc", "community") in {field[-2:] for field in others}
    assert sounding - secrets - others == set()
    assert secrets & others == set()


@pytest.mark.parametrize(
    "field",
    [
        ("addressing", "password"),
        ("bgp", "neighbors", "md5Password"),
        ("cellular", "simPin"),
        ("endpointProperties", "key"),
        ("ntpServer", "keys", "key"),
        ("primary", "secret"),
        ("snmp", "snmpv2c", "community"),
        ("snmp", "snmpv2c", "communityList"),
        ("v6Detail", "ospf", "authPassphrase"),
        ("vendorSpecificData", "clientSecret"),
    ],
    ids=".".join,
)
def test_a_secret_is_masked_wherever_its_field_stands(field: tuple[str, ...]) -> None:
    value: Json = "s3cret"
    hidden: Json = "***"
    for key in reversed(field):
        value, hidden = {key: value}, {key: hidden}
    assert masked([{"data": value}]) == [{"data": hidden}]
    assert masked("s3cret", at=field) == "***"


@pytest.mark.parametrize(
    "field",
    [
        ("authentication", "key"),
        ("bgp", "uplinkCommunity"),
        ("orc", "community"),
        ("radiusAuthentication", "macBypass"),
        ("sites", "pskType"),
        ("ssh", "keys", "key"),
    ],
    ids=".".join,
)
def test_a_field_that_only_sounds_like_a_secret_is_shown(
    field: tuple[str, ...],
) -> None:
    assert masked("shown", at=field) == "shown"


def test_all_that_a_secret_holds_is_secret() -> None:
    assert is_secret(("cellular", "password", "value"))
    assert masked("s3cret", at=("snmpv2c", "communityList", "name")) == "***"
    assert not is_secret(("cellular",))


def test_a_secret_the_vco_encrypted_is_masked_in_any_field() -> None:
    assert masked({"a": ["{ENCRYPTED}c2VjcmV0", "shown"]}) == {"a": ["***", "shown"]}


def test_a_secret_that_is_not_set_is_shown_as_it_is() -> None:
    data: dict[str, Json] = {"password": "", "psk": None, "md5Password": False}
    assert masked(data) == data
    assert masked({"snmpv2c": {"communityList": ["s3cret", ""]}}) == {
        "snmpv2c": {"communityList": ["***", ""]}
    }
