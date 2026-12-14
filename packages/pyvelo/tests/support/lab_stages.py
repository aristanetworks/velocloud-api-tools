import copy
import dataclasses
import functools
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final, cast

from pyvelo.config.bindings.base import Names, Unrepresentable
from pyvelo.config.snapshot import EdgeWire, ProfileWire, Snapshot, snapshot_from_json
from pyvelo.core.json import Json

type Entries = dict[str, dict[str, Json]]
type Change = Callable[[Any], None]

FIXTURES: Final = (
    Path(__file__).parents[1] / "fixtures" / "lab" / "7.0.1.2" / "hub_and_spokes"
)
STAGES: Final = tuple(sorted(p.stem for p in (FIXTURES / "stages").glob("*.json")))


def manifest(stage: str) -> dict[str, Json]:
    return json.loads((FIXTURES / "stages" / f"{stage}.json").read_text())


def entries(found: dict[str, Json], kind: str) -> Entries:
    return cast("Entries", found[kind])


def module_hashes(stage: str) -> list[str]:
    found = manifest(stage)
    return [
        digest
        for kind in ("profiles", "edges")
        for entry in entries(found, kind).values()
        for digest in cast("dict[str, str]", entry["modules"]).values()
    ]


@functools.cache
def module(digest: str) -> str:
    return (FIXTURES / "modules" / f"{digest}.json").read_text()


def stage_json(stage: str) -> dict[str, Json]:
    found = manifest(stage)
    for kind in ("profiles", "edges"):
        for entry in entries(found, kind).values():
            hashes = cast("dict[str, str]", entry["modules"])
            entry["modules"] = {
                name: json.loads(module(digest)) for name, digest in hashes.items()
            }
    return found


def _by_id[T](name: str) -> dict[int, T]:
    found: dict[str, T] = json.loads((FIXTURES / name).read_text())
    return {int(key): value for key, value in found.items()}


@functools.cache
def applications() -> dict[int, str]:
    return _by_id("applications.json")


@functools.cache
def categories() -> dict[int, str]:
    return _by_id("application_classes.json")


@functools.cache
def application_categories() -> dict[int, int]:
    return _by_id("application_categories.json")


def snapshot(stage: str) -> Snapshot:
    return snapshot_from_json(
        stage_json(stage), applications(), categories(), application_categories()
    )


def profile_at(stage: str, name: str = "ut1-spoke") -> tuple[ProfileWire, Names]:
    found = snapshot(stage)
    return found.profiles[name], Names.of(found)


def edge_at(stage: str, name: str) -> tuple[EdgeWire, Names]:
    found = snapshot(stage)
    return found.edges[name], Names.of(found)


def edited[W: (ProfileWire, EdgeWire)](wire: W, change: Callable[[Any], None]) -> W:
    modules = copy.deepcopy(dict(wire.modules))
    change(modules)
    return dataclasses.replace(wire, modules=modules)


def rule_step(name: str) -> dict[str, Json]:
    return json.loads((FIXTURES / "rule_steps" / f"{name}.json").read_text())


def readable[T](found: T | Unrepresentable) -> T:
    assert not isinstance(found, Unrepresentable), found
    return found
