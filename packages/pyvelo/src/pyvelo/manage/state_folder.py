"""A folder per target.

It holds applied.yaml, ids.yaml, completed.yaml, resources/, building/ and sending/,
and renaming.yaml while a rename is under way.
"""

import json
import os
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Final, Literal, final, get_args

from pyvelo.manage.file_names import file_stem, name_of_stem
from pyvelo.manage.flatten import Flat
from pyvelo.manage.load import document_file, folder_of
from pyvelo.manage.model import RESOURCES, ResourceKey, kind_noun
from pyvelo.manage.model.common import NAME
from pyvelo.manage.ownership import Kind
from pyvelo.manage.plan import resource_order
from pyvelo.manage.state import (
    EMPTY,
    Building,
    Completion,
    ModuleKey,
    State,
    StateError,
)
from pyvelo.manage.state_rename import (
    JOURNAL,
    moved_completions,
    refuse_rename,
    stopped_rename_leftover,
)
from pyvelo.manage.state_text import (
    Renaming,
    commit_of,
    completed_of,
    completed_text,
    ids_of,
    key_text,
    leaves_of,
    leaves_text,
    read_state_file,
    renaming_text,
    sending_of,
    sending_text,
)

type _Part = Literal["resources", "building", "sending"]
_FILE_PARTS: Final[tuple[_Part, ...]] = get_args(_Part.__value__)
_BUILDING_PARTS: Final = _FILE_PARTS[1:]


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

    def _file(self, part: _Part, key: ResourceKey) -> Path:
        return self._home / part / document_file(key)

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
        leftover = stopped_rename_leftover(self._home, self._root, lines)
        if leftover is not None:
            self._drop_key(leftover)
            self._drop(self._home / JOURNAL)
        completed = dict(self._completed)
        return State(
            commit,
            {key: vco_id for key, vco_id in lines.items() if vco_id is not None},
            frozenset(key for key, vco_id in lines.items() if vco_id is None),
            self._read_resources(),
            self._read_building(),
            completed,
        )

    def id_lines(self) -> Mapping[ResourceKey, int | None]:
        """The ids lines: a VCO ID, or None for a pending create."""
        return dict(self._id_lines())

    def _files(self, part: _Part) -> dict[ResourceKey, Path]:
        return {
            self._key_of(kind, path): path
            for kind in RESOURCES
            for path in sorted((self._home / part / folder_of(kind)).glob("*.yaml"))
        }

    def _key_of(self, kind: Kind, path: Path) -> ResourceKey:
        name = name_of_stem(path.stem)
        if name is not None:
            return ResourceKey(kind, name)
        named = [key.name for key in self._id_lines() if key.kind == kind]
        stated = read_state_file(path, self._root, dict).get(NAME[-1])
        if isinstance(stated, str):
            named.append(stated)
        for candidate in named:
            if file_stem(candidate) == path.stem:
                return ResourceKey(kind, candidate)
        shown = path.relative_to(self._root)
        raise StateError(
            f"{shown}: no line names the {kind_noun(kind)} this shortened file"
            " name stands for"
        )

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
        self._drop(*(self._file(part, key) for part in _BUILDING_PARTS))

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

        Call it before writing anything under *new*. A stop leaves the renaming
        file, by which `load` keeps the key `ids.yaml` names and drops the other.
        """
        lines = self._id_lines()
        refuse_rename(old, new, lines)
        before = self._changes
        journal = self._home / JOURNAL
        self._write(journal, renaming_text(Renaming(old, new)))
        for part in _FILE_PARTS:
            source = self._file(part, old)
            if source.exists():
                self._write(self._file(part, new), source.read_text(encoding="utf-8"))
        completed = self._completed_lines()
        if moved := moved_completions(completed, old, new):
            completed.update(moved)
            self._save_completed()
        lines[new] = lines.pop(old)
        self._save_ids()
        self._drop_key(old)
        self._drop(journal)
        self._changes = min(self._changes, before + 1)

    def _drop_key(self, key: ResourceKey) -> None:
        self._drop(*(self._file(part, key) for part in _FILE_PARTS))
        self.drop_completed(key)
