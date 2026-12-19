import dataclasses
from collections.abc import Callable, Iterator, Mapping
from ipaddress import IPv4Network
from typing import Protocol, final, override

from lab_stages import snapshot
from pyvelo.config.bindings import (
    ADDRESS_GROUP,
    EDGE,
    EDGE_SEGMENT,
    PROFILE,
    PROFILE_SEGMENT,
)
from pyvelo.config.bindings.base import Names, Source
from pyvelo.config.model import AddressGroup
from pyvelo.config.read import read_object_group
from pyvelo.config.snapshot import (
    EDGE_MODULES,
    EDGE_MODULES_IF_PRESENT,
    PROFILE_MODULES,
    EdgeWire,
    ProfileWire,
)
from pyvelo.core.json import Json

LATEST = snapshot("38-transport-groups")


class _Bound[W](Protocol):
    @property
    def source(self) -> Source: ...
    @property
    def get(self) -> Callable[[W, Names], object]: ...


@final
class _Recorded(Mapping[str, dict[str, Json]]):
    def __init__(self, modules: Mapping[str, dict[str, Json]]) -> None:
        self._modules = modules
        self.read: set[str] = set()

    @override
    def __getitem__(self, key: str) -> dict[str, Json]:
        self.read.add(key)
        return self._modules[key]

    @override
    def __iter__(self) -> Iterator[str]:
        return iter(self._modules)

    @override
    def __len__(self) -> int:
        return len(self._modules)


def modules_read[W: (ProfileWire, EdgeWire)](
    binding: _Bound[W], wires: Mapping[str, W]
) -> set[str]:
    found: set[str] = set()
    for wire in wires.values():
        recorded = _Recorded(wire.modules)
        binding.get(dataclasses.replace(wire, modules=recorded), Names.of(LATEST))
        found |= recorded.read
    return found


def test_each_profile_binding_reads_the_module_it_writes() -> None:
    for binding in (*PROFILE, *PROFILE_SEGMENT):
        assert binding.source in modules_read(binding, LATEST.profiles), binding.field


def test_each_edge_binding_reads_the_module_it_writes() -> None:
    for binding in (*EDGE, *EDGE_SEGMENT):
        read = modules_read(binding, LATEST.edges)
        if binding.source == "record":
            assert read == set(), binding.field
        else:
            assert binding.source in read, binding.field


def test_module_sources_are_modules_the_snapshot_keeps() -> None:
    assert {b.source for b in (*PROFILE, *PROFILE_SEGMENT)} <= PROFILE_MODULES
    edge_sources = {b.source for b in (*EDGE, *EDGE_SEGMENT)} - {"record"}
    assert edge_sources <= EDGE_MODULES | EDGE_MODULES_IF_PRESENT
    assert {b.source for b in ADDRESS_GROUP} == {"object"}


def test_address_groups_read_through_their_registry() -> None:
    found = snapshot("01-address-group")
    row = found.address_groups["ut1-dc-servers"]
    read = read_object_group("AddressGroup", row, Names.of(found))
    assert read.value == AddressGroup(
        kind="AddressGroup",
        name="ut1-dc-servers",
        prefixes=(IPv4Network("10.99.0.0/16"),),
    )
