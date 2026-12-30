import dataclasses
import functools
from typing import Any, Final

import pytest
from fill_helpers import fill
from lab_stages import (
    ROOTS,
    SPOKE_EDGES_STAGE,
    WRITE_CHECKS,
    Stage,
    snapshot,
)
from put_context import desired_at, held_skips, resources_at, wire_of
from put_frames_lan import ignored_blocks_deleted
from pyvelo.manage.bindings.helpers import as_object
from pyvelo.manage.bindings.module_writes import (
    CREATION_PUTS,
    module_changed,
    module_payload,
    put_creation,
    put_source,
)
from pyvelo.manage.bindings.puts import (
    EDGE_PUTS,
    EDGE_SEGMENT_PUTS,
    PROFILE_PUTS,
    PROFILE_SEGMENT_PUTS,
)
from pyvelo.manage.bindings.resources_ops import CREATION_WRITES
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.read import Observation, read_snapshot
from pyvelo.manage.snapshot import EDGE_MODULES_IF_PRESENT, Snapshot
from pyvelo.wire.fills import blocks_added
from schedule_helpers import SPOKE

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
    assert all(
        block[:2] == ("segments", "outbound")
        for block in blocks_added("firewall", data, fill())
    )
    assert data["stateful_firewall_enabled"] is False
    assert put_creation(written, "firewall", ctx).modules == written.modules


def test_module_payload_sends_refs_as_an_object() -> None:
    wire: Any = wire_of(CREATE_CHECK[1], CLONED, WRITE_CHECKS)
    module = wire.modules["firewall"]
    found = module_payload(wire, "firewall")
    assert found == (module["id"], module["data"], module.get("refs") or {})


def with_secret(part: str, secret: str, *, beside: str = "the same") -> Snapshot:
    read = snapshot(SPOKE_EDGES_STAGE)
    wire = read.profiles[SPOKE.name]
    module = wire.modules["deviceSettings"]
    held = {**as_object(module[part]), "added": [{"secret": secret, "beside": beside}]}
    modules = {**wire.modules, "deviceSettings": {**module, part: held}}
    changed = dataclasses.replace(wire, modules=modules)
    return dataclasses.replace(read, profiles={SPOKE.name: changed})


def settings_changed(before: Snapshot, after: Snapshot) -> bool:
    return module_changed(before, after, SPOKE, "deviceSettings")


@pytest.mark.parametrize("part", ["data", "refs"])
def test_a_secret_encrypted_anew_is_no_change(part: str) -> None:
    first, second = (with_secret(part, f"{{ENCRYPTED}}{n}") for n in "12")
    assert not settings_changed(first, second)


@pytest.mark.parametrize("part", ["data", "refs"])
def test_a_change_beside_an_encrypted_secret_is_a_change(part: str) -> None:
    first = with_secret(part, "{ENCRYPTED}1")
    second = with_secret(part, "{ENCRYPTED}2", beside="another")
    assert settings_changed(first, second)


@pytest.mark.parametrize(
    ("before", "after"), [("one", "two"), ("one", "{ENCRYPTED}1"), ("{ENCRYPTED}1", "")]
)
def test_a_secret_that_is_not_encrypted_in_both_reads_is_compared(
    before: str, after: str
) -> None:
    assert settings_changed(with_secret("data", before), with_secret("data", after))
