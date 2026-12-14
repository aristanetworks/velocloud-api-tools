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
WRITE_CHECKS: Final = FIXTURES.parent / "write_checks"
STAGES: Final = tuple(sorted(p.stem for p in (FIXTURES / "stages").glob("*.json")))
CHECK_STAGES: Final = tuple(
    sorted(p.stem for p in (WRITE_CHECKS / "stages").glob("*.json"))
)


def manifest(stage: str, root: Path = FIXTURES) -> dict[str, Json]:
    return json.loads((root / "stages" / f"{stage}.json").read_text())


def entries(found: dict[str, Json], kind: str) -> Entries:
    return cast("Entries", found[kind])


def module_hashes(stage: str, root: Path = FIXTURES) -> list[str]:
    found = manifest(stage, root)
    return [
        digest
        for kind in ("profiles", "edges")
        for entry in entries(found, kind).values()
        for digest in cast("dict[str, str]", entry["modules"]).values()
    ]


@functools.cache
def module(digest: str, root: Path = FIXTURES) -> str:
    return (root / "modules" / f"{digest}.json").read_text()


def stage_json(stage: str, root: Path = FIXTURES) -> dict[str, Json]:
    found = manifest(stage, root)
    for kind in ("profiles", "edges"):
        for entry in entries(found, kind).values():
            hashes = cast("dict[str, str]", entry["modules"])
            entry["modules"] = {
                name: json.loads(module(digest, root))
                for name, digest in hashes.items()
            }
    return found


def _by_id[T](name: str, root: Path) -> dict[int, T]:
    found: dict[str, T] = json.loads((root / name).read_text())
    return {int(key): value for key, value in found.items()}


@functools.cache
def applications(root: Path = FIXTURES) -> dict[int, str]:
    return _by_id("applications.json", root)


@functools.cache
def categories(root: Path = FIXTURES) -> dict[int, str]:
    return _by_id("application_classes.json", root)


@functools.cache
def application_categories(root: Path = FIXTURES) -> dict[int, int]:
    return _by_id("application_categories.json", root)


def snapshot(stage: str, root: Path = FIXTURES) -> Snapshot:
    return snapshot_from_json(
        stage_json(stage, root),
        applications(root),
        categories(root),
        application_categories(root),
    )


def profile_at(stage: str, name: str = "ut1-spoke") -> tuple[ProfileWire, Names]:
    found = snapshot(stage)
    return found.profiles[name], Names.of(found)


def edge_at(stage: str, name: str) -> tuple[EdgeWire, Names]:
    found = snapshot(stage)
    return found.edges[name], Names.of(found)


def edited[W: (ProfileWire, EdgeWire)](wire: W, change: Change) -> W:
    modules = copy.deepcopy(dict(wire.modules))
    change(modules)
    return dataclasses.replace(wire, modules=modules)


def rule_step(name: str) -> dict[str, Json]:
    return json.loads((FIXTURES / "rule_steps" / f"{name}.json").read_text())


def readable[T](found: T | Unrepresentable) -> T:
    assert not isinstance(found, Unrepresentable), found
    return found
