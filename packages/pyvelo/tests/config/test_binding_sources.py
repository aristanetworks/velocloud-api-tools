from ipaddress import IPv4Network
from typing import get_args

from lab_stages import snapshot
from pyvelo.config.bindings import (
    ADDRESS_GROUP,
    EDGE,
    EDGE_SEGMENT,
    PROFILE,
    PROFILE_SEGMENT,
    RECORD_FIELDS,
)
from pyvelo.config.bindings.base import Names, Source
from pyvelo.config.model import AddressGroup
from pyvelo.config.read import read_address_group
from pyvelo.config.snapshot import EDGE_MODULES, PROFILE_MODULES

REGISTRIES = (PROFILE, PROFILE_SEGMENT, EDGE, EDGE_SEGMENT, ADDRESS_GROUP)


def test_every_binding_names_a_source() -> None:
    found = {b.field: b.source for registry in REGISTRIES for b in registry}
    assert set(found.values()) <= set(get_args(Source.__value__))
    assert {f for f, s in found.items() if s == "record"} == RECORD_FIELDS


def test_module_sources_are_modules_the_snapshot_keeps() -> None:
    assert {b.source for b in (*PROFILE, *PROFILE_SEGMENT)} <= PROFILE_MODULES
    assert {b.source for b in (*EDGE, *EDGE_SEGMENT)} - {"record"} <= EDGE_MODULES
    assert {b.source for b in ADDRESS_GROUP} == {"object"}


def test_address_groups_read_through_their_registry() -> None:
    found = snapshot("01-address-group")
    row = found.address_groups["ut1-dc-servers"]
    read = read_address_group("ut1-dc-servers", row, Names.of(found))
    assert read.value == AddressGroup(
        kind="AddressGroup",
        name="ut1-dc-servers",
        prefixes=(IPv4Network("10.99.0.0/16"),),
    )
