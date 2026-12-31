import copy
import dataclasses
import functools
import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Final, cast

from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Names, PerKeyOf, Unrepresentable
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.snapshot import EdgeWire, ProfileWire, Snapshot, snapshot_from_json

type Entries = dict[str, dict[str, Json]]
type Change = Callable[[Any], None]
type Stage = tuple[Path, str]

FIXTURES: Final = (
    Path(__file__).parents[1] / "fixtures" / "lab" / "7.0.1.2" / "hub_and_spokes"
)
LAB: Final = FIXTURES.parent
SPOKE_EDGES_STAGE: Final = "17-spoke-edges"
WRITE_CHECKS: Final = LAB / "write_checks"
VLAN_UI: Final = LAB / "runs" / "vlan-ui"
STAGES: Final = tuple(sorted(p.stem for p in (FIXTURES / "stages").glob("*.json")))
CHECK_STAGES: Final = tuple(
    sorted(p.stem for p in (WRITE_CHECKS / "stages").glob("*.json"))
)
ROOTS: Final[tuple[Stage, ...]] = (
    *((FIXTURES, s) for s in STAGES),
    *((WRITE_CHECKS, s) for s in CHECK_STAGES),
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
    found.setdefault("service_groups", [])
    return found


def _by_id[T](name: str) -> dict[int, T]:
    found: dict[str, T] = json.loads((LAB / name).read_text())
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


def snapshot(stage: str, root: Path = FIXTURES) -> Snapshot:
    return snapshot_from_json(
        stage_json(stage, root),
        applications(),
        categories(),
        application_categories(),
    )


def _moved[W](wires: Mapping[str, W], old: str, new: str, named: W) -> dict[str, W]:
    return {k: v for k, v in wires.items() if k != old} | {new: named}


def renamed_in_vco(found: Snapshot, old: ResourceKey, new: str) -> Snapshot:
    name = {"name": new}
    match old.kind:
        case "Profile":
            wire = found.profiles[old.name]
            named = dataclasses.replace(wire, record=wire.record | name)
            return dataclasses.replace(
                found, profiles=_moved(found.profiles, old.name, new, named)
            )
        case "Edge":
            edge = found.edges[old.name]
            moved = dataclasses.replace(edge, record=edge.record | name)
            return dataclasses.replace(
                found, edges=_moved(found.edges, old.name, new, moved)
            )
        case "AddressGroup":
            row = found.address_groups[old.name] | name
            groups = _moved(found.address_groups, old.name, new, row)
            return dataclasses.replace(found, address_groups=groups)
        case "ServiceGroup":
            row = found.service_groups[old.name] | name
            groups = _moved(found.service_groups, old.name, new, row)
            return dataclasses.replace(found, service_groups=groups)


def profile_at(
    stage: str, name: str = "ut1-spoke", root: Path = FIXTURES
) -> tuple[ProfileWire, Names]:
    found = snapshot(stage, root)
    return found.profiles[name], Names.of(found)


def edge_at(stage: str, name: str, root: Path = FIXTURES) -> tuple[EdgeWire, Names]:
    found = snapshot(stage, root)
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


def readable_keys[K, T](found: PerKeyOf[K, T]) -> dict[K, T]:
    keys = readable(found)
    held = {k: v for k, v in keys.items() if isinstance(v, Unrepresentable)}
    assert not held, held
    return {k: v for k, v in keys.items() if not isinstance(v, Unrepresentable)}
