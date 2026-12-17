"""A folder per target.

It holds applied.yaml, ids.yaml, completed.yaml, resources/, building/ and sending/.
"""

import json
import os
import tempfile
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Final, final

from pyvelo.config.flatten import Flat
from pyvelo.config.load import folder_of
from pyvelo.config.model import RESOURCES, ResourceKey
from pyvelo.config.plan import resource_order
from pyvelo.config.state import EMPTY, Building, Completion, ModuleKey, State
from pyvelo.config.state_text import (
    commit_of,
    completed_of,
    completed_text,
    ids_of,
    key_text,
    leaves_of,
    leaves_text,
    read_state_file,
    sending_of,
    sending_text,
)

_FILE_PARTS: Final = ("resources", "building", "sending")
_ANCHOR_PARTS: Final = _FILE_PARTS[:2]


def _sync_folder(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _atomic(path: Path, text: str) -> bool:
    if path.exists() and path.read_text(encoding="utf-8") == text:
        return False
    created = [p for p in reversed(path.parents) if not p.exists()]
    path.parent.mkdir(parents=True, exist_ok=True)
    for folder in created:
        _sync_folder(folder.parent)
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)  # noqa: PTH105  # atomic swap, patched in tests
        _sync_folder(path.parent)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise
    return True


@final
class FolderStore:
    """The `StateStore` kept as files under `root / target`."""

    def __init__(self, root: Path, target: str) -> None:
        """Keep the state of *target* under *root*."""
        self._root = root
        self._home = root / target
        self._lines: dict[ResourceKey, int | None] | None = None
        self._completed: dict[ModuleKey, Completion] | None = None
        self._changes = 0

    @property
    def changes(self) -> int:
        """How many writes changed a byte."""
        return self._changes

    def _write(self, path: Path, text: str) -> None:
        if _atomic(path, text):
            self._changes += 1

    def _drop(self, *paths: Path) -> None:
        for path in paths:
            if path.exists():
                path.unlink()
                _sync_folder(path.parent)
                self._changes += 1

    def _file(self, part: str, key: ResourceKey) -> Path:
        return self._home / part / folder_of(key.kind) / f"{key.name}.yaml"

    def _read_ids(self) -> dict[ResourceKey, int | None]:
        path = self._home / "ids.yaml"
        return read_state_file(path, self._root, ids_of) if path.exists() else {}

    def _id_lines(self) -> dict[ResourceKey, int | None]:
        if self._lines is None:
            self._lines = self._read_ids()
        return self._lines

    def _save_ids(self) -> None:
        lines = self._id_lines()
        path = self._home / "ids.yaml"
        if not lines:
            self._drop(path)
            return
        text = "".join(
            f"{key_text(key.label)}: "
            f"{'pending' if lines[key] is None else lines[key]}\n"
            for key in sorted(lines, key=resource_order)
        )
        self._write(path, text)

    def _read_completed(self) -> dict[ModuleKey, Completion]:
        path = self._home / "completed.yaml"
        return read_state_file(path, self._root, completed_of) if path.exists() else {}

    def _completed_lines(self) -> dict[ModuleKey, Completion]:
        if self._completed is None:
            self._completed = self._read_completed()
        return self._completed

    def _save_completed(self) -> None:
        lines = self._completed_lines()
        path = self._home / "completed.yaml"
        if lines:
            self._write(path, completed_text(lines))
        else:
            self._drop(path)

    def load(self) -> State:
        """The stored state, or `EMPTY`."""
        if not self._home.is_dir():
            return EMPTY
        for leftover in self._home.rglob(".tmp-*"):
            leftover.unlink(missing_ok=True)
        applied = self._home / "applied.yaml"
        commit = (
            read_state_file(applied, self._root, commit_of)
            if applied.exists()
            else None
        )
        lines = self._read_ids()
        self._lines = dict(lines)
        self._completed = self._read_completed()
        self._drop_orphans(lines.keys())
        completed = dict(self._completed)
        return State(
            commit,
            {key: vco_id for key, vco_id in lines.items() if vco_id is not None},
            frozenset(key for key, vco_id in lines.items() if vco_id is None),
            self._read_resources(),
            self._read_building(),
            completed,
        )

    def _drop_orphans(self, named: Collection[ResourceKey]) -> None:
        """Drop a rename's leftover: an unnamed key with a named key's file."""
        for part in _ANCHOR_PARTS:
            found = self._files(part)
            unnamed = {key: path for key, path in found.items() if key not in named}
            kinds = {key.kind for key in unnamed}
            copies = {
                (key.kind, path.read_bytes())
                for key, path in found.items()
                if key in named and key.kind in kinds
            }
            for key, path in unnamed.items():
                if (key.kind, path.read_bytes()) in copies:
                    self._drop(*(self._file(each, key) for each in _FILE_PARTS))
                    self.drop_completed(key)

    def id_lines(self) -> Mapping[ResourceKey, int | None]:
        """The ids lines: a VCO ID, or None for a pending create."""
        return dict(self._id_lines())

    def _files(self, part: str) -> dict[ResourceKey, Path]:
        return {
            ResourceKey(kind, path.name.removesuffix(".yaml")): path
            for kind in RESOURCES
            for path in sorted((self._home / part / folder_of(kind)).glob("*.yaml"))
        }

    def _read_resources(self) -> dict[ResourceKey, Flat]:
        return {
            key: Flat(read_state_file(path, self._root, leaves_of), frozenset())
            for key, path in self._files("resources").items()
        }

    def _read_building(self) -> dict[ResourceKey, Building]:
        readings = self._files("building")
        sendings = self._files("sending")
        return {
            key: Building(
                read_state_file(readings[key], self._root, leaves_of)
                if key in readings
                else {},
                read_state_file(sendings[key], self._root, sending_of)
                if key in sendings
                else None,
            )
            for key in readings.keys() | sendings.keys()
        }

    def set_pending(self, key: ResourceKey) -> None:
        """Record a create about to be sent."""
        self._id_lines()[key] = None
        self._save_ids()

    def set_id(self, key: ResourceKey, vco_id: int) -> None:
        """Record the ID the VCO gave *key*."""
        self._id_lines()[key] = vco_id
        self._save_ids()

    def drop_id(self, key: ResourceKey) -> None:
        """Forget *key*'s ID or pending line."""
        self._id_lines().pop(key, None)
        self._save_ids()

    def write_resource(self, key: ResourceKey, flat: Flat) -> None:
        """Replace *key*'s state."""
        self._write(self._file("resources", key), leaves_text(flat.leaves))

    def drop_resource(self, key: ResourceKey) -> None:
        """Remove *key*'s state."""
        self._drop(self._file("resources", key))

    def write_building(self, key: ResourceKey, building: Building) -> None:
        """Replace *key*'s building files."""
        self._write(self._file("building", key), leaves_text(building.reading))
        sending = self._file("sending", key)
        if building.sending is None:
            self._drop(sending)
        else:
            self._write(sending, sending_text(building.sending))

    def drop_building(self, key: ResourceKey) -> None:
        """Remove *key*'s building files."""
        self._drop(self._file("building", key), self._file("sending", key))

    def set_applied(self, commit: str) -> None:
        """Record the commit last applied."""
        self._write(self._home / "applied.yaml", f"commit: {json.dumps(commit)}\n")

    def set_completed(self, key: ModuleKey, completion: Completion) -> None:
        """Record that the engine completed *key*, a profile's module."""
        if key.resource.kind != "Profile":
            message = f"{key.resource.label}: only a profile's modules are completed"
            raise ValueError(message)
        self._completed_lines()[key] = completion
        self._save_completed()

    def drop_completed(self, key: ResourceKey) -> None:
        """Forget every module of *key* recorded complete."""
        lines = self._completed_lines()
        dropped = [m for m in lines if m.resource == key]
        for module in dropped:
            del lines[module]
        if dropped:
            self._save_completed()

    def rename(self, old: ResourceKey, new: ResourceKey) -> None:
        """Move *old*'s ids line, files and completed lines to *new*, of its kind.

        New files, then the ids line, then old files sending first: a stop leaves
        one complete key and a copy of its resource or building file to drop.
        """
        if old.kind != new.kind:
            message = f"{old.label} cannot become {new.label}: a rename keeps the kind"
            raise ValueError(message)
        lines = self._id_lines()
        if old in lines and new in lines:
            message = f"{old.label} cannot become {new.label}: it is already recorded"
            raise ValueError(message)
        before = self._changes
        moving = [
            (self._file(part, old), self._file(part, new)) for part in _FILE_PARTS
        ]
        moving = [(source, target) for source, target in moving if source.exists()]
        for source, target in moving:
            self._write(target, source.read_text(encoding="utf-8"))
        completed = self._completed_lines()
        modules = [m for m in completed if m.resource == old]
        for module in modules:
            completed[ModuleKey(new, module.module)] = completed[module]
        if modules:
            self._save_completed()
        if old in lines:
            lines[new] = lines.pop(old)
            self._save_ids()
        self.drop_completed(old)
        self._drop(*(source for source, _ in reversed(moving)))
        self._changes = min(self._changes, before + 1)
