import hashlib
import json
import sys
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from json_strings import object_at, secret_key
from lab_replay import UUID
from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.manage.snapshot import (
    edge_wire,
    modules_by_name,
    object_rows,
    profile_wire,
    vco_id,
    vco_name,
)
from templates_at import REDACTED

_NAMESPACE: Final = uuid.UUID("6f1d2c3e-0000-5000-8000-0000000000aa")
_HIDDEN: Final = frozenset({"enterpriseLogicalId"})
EDGE_NAME: Final = "drift-edge"
PROFILE_NAME: Final = "drift-profile"
RENAMED: Final = "-renamed"
UI_EDIT_STAGES: Final[Mapping[str, str]] = {
    "01": "01-before",
    "02": "02-vlan-address-edit",
    "03": "03-profile-rename",
}


@dataclass(frozen=True)
class _Redactor:
    names: Mapping[str, str]
    ids: dict[str, str] = field(default_factory=dict[str, str])

    def value(self, value: Json) -> Json:
        if is_dict(value):
            return {k: self._field(k, v) for k, v in value.items()}
        if is_list(value):
            return [self.value(item) for item in value]
        if isinstance(value, str) and UUID.match(value):
            invented = str(uuid.uuid5(_NAMESPACE, str(len(self.ids))))
            return self.ids.setdefault(value, invented)
        if isinstance(value, str):
            return self.names.get(value, value)
        return value

    def _field(self, key: str, value: Json) -> Json:
        if key in _HIDDEN:
            return None
        if secret_key(key):
            return REDACTED
        return self.value(value)


def _rows(value: Json) -> list[Json]:
    assert is_list(value), value
    return value


def _written(module: Json, out: Path) -> str:
    text = json.dumps(module, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha1(text.encode()).hexdigest()[:16]  # noqa: S324 (a file name, not security)
    _ = (out / "modules" / f"{digest}.json").write_text(text)
    return digest


def _modules(configuration: Json) -> dict[str, dict[str, Json]]:
    return modules_by_name(_rows(object_at(configuration)["modules"]))


def _digests(modules: Mapping[str, Json], out: Path) -> dict[str, Json]:
    return {name: _written(row, out) for name, row in sorted(modules.items())}


def _json(path: Path) -> dict[str, Json]:
    return object_at(json.loads(path.read_text()))


def _edge_files(read: Path) -> list[dict[str, Json]]:
    return [_json(path) for path in sorted((read / "edges").glob("*.json"))]


def _named(read: Path, names: dict[str, str], invented: dict[int, str]) -> set[int]:
    (edge,) = _edge_files(read)
    _, profile = _rows(edge["stack"])
    used = object_at(profile)
    roles = ((object_at(edge, "edge"), EDGE_NAME), (used, PROFILE_NAME))
    for row, role in roles:
        base = invented.setdefault(vco_id(row), role)
        name = vco_name(row)
        if name not in names:
            names[name] = base if base not in names.values() else base + RENAMED
    return {vco_id(used)}


def _stage(
    read: Path, out: Path, redactor: _Redactor, kept: set[int]
) -> dict[str, Json]:
    inventory = object_at(redactor.value(_json(read / "inventory.json")))
    profiles: dict[str, Json] = {}
    for path in sorted((read / "profiles").glob("*.json")):
        raw = _json(path)
        if vco_id(raw) in kept:
            found = object_at(redactor.value(raw))
            modules = _modules(found)
            profiles[vco_name(found)] = {
                "modules": _digests(modules, out),
                "record": profile_wire(found, modules).record,
            }
    edges: dict[str, Json] = {}
    for raw in _edge_files(read):
        found = object_at(redactor.value(raw))
        own, profile = _rows(found["stack"])
        modules = _modules(own)
        record = edge_wire(object_at(found, "edge"), modules, None).record
        edges[vco_name(record)] = {
            "modules": _digests(modules, out),
            "profile": vco_name(object_at(profile)),
            "record": {"licenses": [], **record},
        }
    found: dict[str, Json] = {"edges": edges, "profiles": profiles}
    for key, listed in (
        ("address_groups", "objectGroups"),
        ("services", "securityVnfs"),
    ):
        found[key] = [*object_rows(_rows(inventory[listed]))]
    return found


def export(capture: Path, stages: Mapping[str, str], out: Path) -> None:
    for folder in ("stages", "modules"):
        (out / folder).mkdir(parents=True, exist_ok=True)
    names: dict[str, str] = {}
    invented: dict[int, str] = {}
    redactor = _Redactor(names)
    for folder, stage in stages.items():
        kept = _named(capture / folder, names, invented)
        found = _stage(capture / folder, out, redactor, kept)
        text = json.dumps(found, indent=1, sort_keys=True) + "\n"
        _ = (out / "stages" / f"{stage}.json").write_text(text)


def main(argv: Sequence[str]) -> None:
    capture, out = map(Path, argv)
    folders = sorted(f.name for f in capture.iterdir() if f.is_dir())
    stages = {f: UI_EDIT_STAGES[f[:2]] for f in folders if f[:2] in UI_EDIT_STAGES}
    export(capture, stages, out)


if __name__ == "__main__":
    main(sys.argv[1:])
