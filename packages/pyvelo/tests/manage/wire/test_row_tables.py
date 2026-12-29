from collections.abc import Iterator, Mapping, Sequence
from typing import Final

import pytest
from fill_helpers import row_named
from lab_stages import ROOTS, profile_at, snapshot
from pyvelo.core.json import ABSENT, Json, Value, copy_json, dig, is_dict
from pyvelo.manage.bindings.helpers import module_data, rows_at
from pyvelo.manage.bindings.vlans_get import networks
from pyvelo.wire.routed_rows import IGNORED, MULTICAST_OFF, RADIUS_OFF
from pyvelo.wire.row_tables import ROUTED_ROW, VLAN_ROW, Key, meanings
from row_values import Changes, Path, with_values


def stored_ports(data: dict[str, Json]) -> Iterator[dict[str, Json]]:
    yield from rows_at(data, "routedInterfaces")
    models = data.get("models")
    for family in models if is_dict(models) else ():
        yield from rows_at(models, family, "routedInterfaces")


HUB: Final = profile_at("03-hub-ge4-routed", "ut1-hub")[0]
PORT: Final = row_named(stored_ports(module_data(HUB, "deviceSettings")), "GE4")
VLAN: Final = row_named(networks(profile_at("10-vlans")[0]), "corp")
AUTO: Final = ("l2", "autonegotiation")
SPEED: Final = ("l2", "speed")
DUPLEX: Final = ("l2", "duplex")
LOSS: Final = ("l2", "losDetection")
PROBE: Final = ("l2", "probeInterval")
OSPF_ON: Final = ("ospf", "enabled")
AREA: Final = ("ospf", "area")


@pytest.mark.parametrize("stored", [ABSENT, None], ids=["absent", "null"])
@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("advertise",), False),
        (("underlayAccounting",), True),
        (("edgeToEdgeEncryption",), True),
        (("pingResponse",), True),
        (("dnsProxy",), False),
        (("trusted",), False),
        (("rpf",), "SPECIFIC"),
        (("description",), ""),
        (("sfpType",), "standard"),
        (("slave",), False),
        (("multicast",), MULTICAST_OFF),
        (("radiusAuthentication",), RADIUS_OFF),
        (("l2", "lldp"), {"enabled": False}),
        (LOSS, False),
        (PROBE, "3"),
        (OSPF_ON, False),
    ],
)
def test_an_absent_or_null_port_key_means_what_the_vco_shows(
    path: Path, value: Json, stored: Value
) -> None:
    assert dig(meanings(with_values(PORT, {path: stored}), ROUTED_ROW), *path) == value


@pytest.mark.parametrize("stored", [ABSENT, None], ids=["absent", "null"])
@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("pingResponse", False),
        ("advertise", False),
        ("dnsProxy", True),
        ("disableV6", False),
        ("cost", 10),
        ("fixedIp", []),
        ("multicast", MULTICAST_OFF),
    ],
)
def test_an_absent_or_null_vlan_key_means_what_the_vco_shows(
    key: str, value: Json, stored: Value
) -> None:
    assert meanings(with_values(VLAN, {(key,): stored}), VLAN_ROW)[key] == value


@pytest.mark.parametrize(
    ("row", "table"), [(PORT, ROUTED_ROW), (VLAN, VLAN_ROW)], ids=["port", "vlan"]
)
def test_an_absent_block_means_its_keys_absent_values(
    row: dict[str, Json], table: Sequence[Key]
) -> None:
    meant = meanings(with_values(row, {("ospf",): ABSENT}), table)
    assert meant["ospf"] == {"enabled": False, "override": False}


@pytest.mark.parametrize("key", ["natDirect", "overlayPreference", "lacp"])
def test_a_key_with_no_absent_meaning_stays_absent(key: str) -> None:
    assert key not in meanings(with_values(PORT, {(key,): ABSENT}), ROUTED_ROW)


IDLE_PORT_VALUES: Final[Mapping[str, tuple[Changes, Path, Json]]] = {
    "rpf": ({("trusted",): False}, ("rpf",), "LOOSE"),
    "rpf, trusted absent": ({("trusted",): ABSENT}, ("rpf",), "LOOSE"),
    "speed": ({AUTO: True}, SPEED, "1G"),
    "duplex": ({AUTO: True}, DUPLEX, "HALF"),
    "probe interval": ({LOSS: False}, PROBE, "5"),
    "OSPF": ({OSPF_ON: False}, AREA, ["0.0.0.0"]),
    "IPv6": ({("disableV6",): True}, ("v6Detail", "advertise"), True),
}
VALUES_IN_EFFECT: Final[Mapping[str, tuple[Changes, Path, Json]]] = {
    "rpf": ({("trusted",): True}, ("rpf",), "LOOSE"),
    "speed": ({AUTO: False}, SPEED, "1G"),
    "duplex": ({AUTO: False}, DUPLEX, "HALF"),
    "probe interval": ({LOSS: True}, PROBE, "5"),
    "OSPF": ({OSPF_ON: True}, AREA, ["0.0.0.0"]),
    "IPv6": ({("disableV6",): False}, ("v6Detail", "advertise"), True),
}


def port_pair(
    under: Changes, path: Path, value: Json
) -> tuple[dict[str, Json], dict[str, Json]]:
    row = with_values(PORT, under)
    other = with_values(row, {path: value})
    assert other != row
    return meanings(row, ROUTED_ROW), meanings(other, ROUTED_ROW)


@pytest.mark.parametrize(
    ("under", "path", "value"), IDLE_PORT_VALUES.values(), ids=IDLE_PORT_VALUES
)
def test_idle_values_do_not_tell_rows_apart(
    under: Changes, path: Path, value: Json
) -> None:
    row, other = port_pair(under, path, value)
    assert row == other


@pytest.mark.parametrize(
    ("under", "path", "value"), VALUES_IN_EFFECT.values(), ids=VALUES_IN_EFFECT
)
def test_a_value_in_effect_tells_rows_apart(
    under: Changes, path: Path, value: Json
) -> None:
    row, other = port_pair(under, path, value)
    assert row != other


@pytest.mark.parametrize(("disable_v6", "same"), [(True, True), (ABSENT, False)])
def test_a_vlan_ipv6_block_counts_only_while_ipv6_is_on(
    disable_v6: Value, *, same: bool
) -> None:
    row = with_values(VLAN, {("disableV6",): disable_v6})
    other = with_values(row, {("v6Detail", "advertise"): False})
    assert other != row
    assert (meanings(row, VLAN_ROW) == meanings(other, VLAN_ROW)) is same


def test_an_idle_key_with_no_absent_meaning_is_left_out() -> None:
    meant = meanings(with_values(PORT, {AUTO: True}), ROUTED_ROW)
    assert "v6Detail" not in meant
    l2 = meant["l2"]
    assert is_dict(l2)
    assert not {"speed", "duplex"} & l2.keys()


def test_ospf_that_is_off_keeps_only_its_switch_and_override() -> None:
    ospf: Json = {"enabled": False, "override": True, "area": 5}
    stored = with_values(VLAN, {("ospf",): ospf})
    assert meanings(stored, VLAN_ROW)["ospf"] == {"enabled": False, "override": True}


def test_an_unknown_key_is_kept() -> None:
    assert meanings(PORT | {"new": 1}, ROUTED_ROW)["new"] == 1


def test_the_stored_row_is_not_changed() -> None:
    stored = with_values(PORT, {("l2", "lldp"): None, ("ospf",): ABSENT})
    before = copy_json(stored)
    meant = meanings(stored, ROUTED_ROW)
    multicast = meant["multicast"]
    assert is_dict(multicast)
    multicast.clear()
    assert stored == before
    assert meanings({}, ROUTED_ROW)["multicast"] == MULTICAST_OFF


def unlisted(row: Mapping[str, Json], table: Sequence[Key], *at: str) -> set[Path]:
    paths = {key.path for key in table}
    found: set[Path] = set()
    for name, value in row.items():
        path = (*at, name)
        if path in paths:
            continue
        inside = any(known[: len(path)] == path for known in paths)
        found |= unlisted(value, table, *path) if inside and is_dict(value) else {path}
    return found


def test_every_key_of_the_captured_rows_is_in_a_table() -> None:
    snapshots = [snapshot(name, root) for root, name in ROOTS]
    wires = [w for s in snapshots for w in (*s.profiles.values(), *s.edges.values())]
    ports = [
        row for w in wires for row in stored_ports(module_data(w, "deviceSettings"))
    ]
    vlans = [row for wire in wires for row in networks(wire)]
    assert {p for row in ports for p in unlisted(row, ROUTED_ROW)} == {
        (key,) for key in IGNORED
    }
    assert vlans
    assert {p for row in vlans for p in unlisted(row, VLAN_ROW)} == set()
