import copy
import dataclasses
from pathlib import Path
from typing import Any, Final

import pytest
from execute_helpers import run, writes
from fake_vco import FakeVco
from lab_stages import edited, profile_at, snapshot
from put_context import desired_at
from pydantic import TypeAdapter, ValidationError
from pyvelo.config.bindings.base import Names, Unrepresentable
from pyvelo.config.bindings.interfaces_get import INTERFACES
from pyvelo.config.bindings.interfaces_put import put_models
from pyvelo.config.model import ResourceKey
from pyvelo.config.model.common import Family
from pyvelo.config.read import read_edge, read_snapshot
from schedule_documents import DOCS, with_guest_lease, with_profile

CREATED: Final = "02-hub-profile-created"
EDGES: Final = "17-spoke-edges"
NOT_USED: Final = "edge1000 is not supported: no deployment uses that hardware"


def _ports_listed_twice(modules: Any) -> None:
    block = modules["deviceSettings"]["data"]["models"]["edge1000"]
    routed = block["routedInterfaces"]
    like = next(r for r in routed if r["name"] == "GE5")
    routed += [copy.deepcopy(like) | {"name": port} for port in ("GE3", "GE4")]


def test_a_profile_reads_every_family_but_edge1000_even_with_ports_listed_twice() -> (
    None
):
    wire, names = profile_at(CREATED, "ut1-hub")
    twice = edited(wire, _ports_listed_twice)
    found = INTERFACES.get(twice, names)
    assert not isinstance(found, Unrepresentable)
    assert "edge1000" not in found
    assert found == INTERFACES.get(wire, names)


def test_writing_the_ports_deletes_the_edge1000_block_and_reads_the_same() -> None:
    wire, names = profile_at(CREATED, "ut1-hub")
    twice = edited(wire, _ports_listed_twice)
    value = INTERFACES.get(twice, names)
    assert not isinstance(value, Unrepresentable)
    written = put_models(twice, value, desired_at(CREATED))
    data: Any = written.modules["deviceSettings"]["data"]
    models = data["models"]
    assert sorted(models) == sorted(value)
    assert INTERFACES.get(written, names) == value


def test_every_profile_is_held_where_the_enterprise_has_edge1000_edges() -> None:
    found = snapshot(EDGES)
    families = {**found.edge_families, "store-9": "edge1000", "store-7": "edge1000"}
    observed = read_snapshot(dataclasses.replace(found, edge_families=families))
    reason = (
        "the enterprise has 2 edge1000 edges ('store-7', 'store-9'); pyvelo does"
        " not manage profiles where edge1000 edges exist, because it ignores a"
        " profile's edge1000 block: no deployment uses that hardware"
    )
    held = {k: o.held for k, o in observed.items() if k.kind == "Profile"}
    assert held == {key: {(): reason} for key in held}
    assert held
    assert () not in observed[ResourceKey("Edge", "ut1-spoke-1")].held


def test_an_edge1000_edge_is_held_whole() -> None:
    found = snapshot(EDGES)
    wire = found.edges["ut1-spoke-1"]
    edge1000 = dataclasses.replace(
        wire, record=wire.record | {"modelNumber": "edge1000"}
    )
    assert read_edge(edge1000, Names.of(found)).held == {(): NOT_USED}


def test_files_cannot_state_edge1000() -> None:
    family = TypeAdapter[str](Family)
    assert family.validate_python("edge1000qat") == "edge1000qat"
    with pytest.raises(ValidationError, match=NOT_USED):
        _ = family.validate_python("edge1000")
    assert "edge1000" not in family.json_schema()["enum"]


async def test_no_profile_is_written_where_the_enterprise_has_edge1000_edges(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    _ = await run(fake, DOCS, tmp_path)
    for record in fake.store.edges.values():
        if record["name"] == "ut1-spoke-1":
            record["modelNumber"] = "edge1000"
    sent = len(fake.calls)
    spoke = with_guest_lease(DOCS.profiles["ut1-spoke"], 8)
    report = await run(fake, with_profile(DOCS, spoke), tmp_path)
    assert not report.ok
    assert writes(fake, sent) == []
