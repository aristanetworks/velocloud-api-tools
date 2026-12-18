import dataclasses
import functools
from typing import Any, Final

import pytest
from lab_stages import (
    ROOTS,
    WRITE_CHECKS,
    Stage,
    snapshot,
)
from put_context import desired_at, held_skips, resources_at, wire_of
from put_frames_lan import ignored_blocks_deleted
from pyvelo.config.bindings.module_writes import (
    CREATION_PUTS,
    module_payload,
    put_creation,
    put_source,
)
from pyvelo.config.bindings.puts import (
    EDGE_PUTS,
    EDGE_SEGMENT_PUTS,
    PROFILE_PUTS,
    PROFILE_SEGMENT_PUTS,
)
from pyvelo.config.bindings.resources_ops import CREATION_WRITES
from pyvelo.config.model import ResourceKey
from pyvelo.config.read import Observation, read_snapshot
from pyvelo.config.snapshot import EDGE_MODULES_IF_PRESENT
from pyvelo.wire import template

FIELDS: Final = {
    kind: {
        source: frozenset(p.binding.field for p in puts if p.binding.source == source)
        for source in dict.fromkeys(p.binding.source for p in puts)
    }
    for kind, puts in (
        ("Profile", (*PROFILE_PUTS, *PROFILE_SEGMENT_PUTS)),
        ("Edge", (*EDGE_PUTS, *EDGE_SEGMENT_PUTS)),
    )
}
CREATE_CHECK: Final = (WRITE_CHECKS, "07-firewall-on-create.0-setup")
SETTINGS_SKIPPED: Final = ("segments", "inbound", "inboundV6")
CLONED: Final = ResourceKey("Profile", "chk-7-p")


@functools.cache
def observed(stage: Stage) -> dict[ResourceKey, Observation]:
    return read_snapshot(snapshot(stage[1], stage[0]))


def _cases() -> list[Any]:
    return [
        pytest.param(stage, key, source, id=f"{stage[1]}-{key.name}-{source}")
        for stage in ROOTS
        for key in resources_at(stage[1], stage[0])
        if key.kind in FIELDS
        for source in FIELDS[key.kind]
    ]


CASES: Final = _cases()


def written_case(stage: Stage, key: ResourceKey, source: Any) -> tuple[Any, Any]:
    read = observed(stage)[key]
    held = held_skips(stage)
    if () in read.held or any((key, f) in held for f in FIELDS[key.kind][source]):
        pytest.skip(f"{key.label}: {source} holds")
    wire: Any = wire_of(stage[1], key, stage[0])
    if source in EDGE_MODULES_IF_PRESENT and source not in wire.modules:
        pytest.skip(f"{key.label}: no {source} module read")
    ctx = desired_at(stage[1], stage[0])
    value: Any = read.value
    return wire, put_source(wire, source, value, ctx)


@pytest.mark.parametrize(("stage", "key", "source"), CASES)
def test_writing_what_was_read_changes_nothing(
    stage: Stage, key: ResourceKey, source: Any
) -> None:
    wire, written = written_case(stage, key, source)
    expected = ignored_blocks_deleted(wire.modules[source])
    assert written.modules[source] == expected
    assert module_payload(written, source) == module_payload(
        dataclasses.replace(wire, modules={**wire.modules, source: expected}), source
    )


@pytest.mark.parametrize(("stage", "key", "source"), CASES)
def test_a_write_changes_only_its_module(
    stage: Stage, key: ResourceKey, source: Any
) -> None:
    wire, written = written_case(stage, key, source)
    assert written.modules.keys() == wire.modules.keys()
    assert all(
        written.modules[m] is wire.modules[m] for m in wire.modules if m != source
    )
    assert written.record is wire.record


def test_creation_puts_match_the_creation_writes() -> None:
    assert tuple(CREATION_PUTS) == CREATION_WRITES["Profile"]


def test_put_creation_on_a_cloned_profile() -> None:
    wire: Any = wire_of(CREATE_CHECK[1], CLONED, WRITE_CHECKS)
    ctx = desired_at(CREATE_CHECK[1], WRITE_CHECKS)
    written = put_creation(wire, "firewall", ctx)
    data: Any = written.modules["firewall"]["data"]
    settings = {k for k in data if k not in SETTINGS_SKIPPED}
    expected: Any = template("firewall_settings")
    assert data["stateful_firewall_enabled"] is True
    assert settings == expected.keys()
    assert put_creation(written, "firewall", ctx).modules == written.modules


def test_module_payload_sends_refs_as_an_object() -> None:
    wire: Any = wire_of(CREATE_CHECK[1], CLONED, WRITE_CHECKS)
    module = wire.modules["firewall"]
    found = module_payload(wire, "firewall")
    assert found == (module["id"], module["data"], module.get("refs") or {})
