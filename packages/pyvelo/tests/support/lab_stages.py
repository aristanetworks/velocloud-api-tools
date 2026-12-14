import functools
import json
from pathlib import Path
from typing import Final, cast

from pyvelo.config.bindings.base import Unrepresentable
from pyvelo.config.snapshot import Snapshot, snapshot_from_json
from pyvelo.core.json import Json

type Entries = dict[str, dict[str, Json]]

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


@functools.cache
def applications() -> dict[int, str]:
    found: dict[str, str] = json.loads((FIXTURES / "applications.json").read_text())
    return {int(key): name for key, name in found.items()}


def snapshot(stage: str) -> Snapshot:
    return snapshot_from_json(stage_json(stage), applications())


def readable[T](found: T | Unrepresentable) -> T:
    assert not isinstance(found, Unrepresentable), found
    return found
