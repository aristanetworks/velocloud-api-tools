"""A state folder per target: applied.yaml, ids.yaml, resources/ and building/."""

import json
import os
import re
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path, PurePosixPath
from typing import cast, final

from pyvelo.config.flatten import FieldPath, Flat, parse_path, render_path
from pyvelo.config.load import folder_of
from pyvelo.config.model import RESOURCES, ResourceKey
from pyvelo.config.ownership import Kind
from pyvelo.config.plan import resource_order
from pyvelo.config.problems import DocumentError
from pyvelo.config.state import EMPTY, Building, Sending, State
from pyvelo.config.yaml import load_yaml
from pyvelo.core.json import Json, is_dict, is_list

_KINDS: dict[str, Kind] = {kind: kind for kind in RESOURCES}
_SENDING = ".sending"
_PLAIN = re.compile(r"[A-Za-z_][^:#\n]*")
_KEYWORDS = frozenset({"true", "false", "null", "yes", "no", "on", "off", "y", "n"})


class StateError(ValueError):
    """A malformed state file, named with its path and line."""


def _key(text: str) -> str:
    plain = (
        _PLAIN.fullmatch(text)
        and text.lower() not in _KEYWORDS
        and text == text.strip()
    )
    return text if plain else json.dumps(text, ensure_ascii=False)


def _json(value: Json) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


def _dump(entries: Mapping[str, Json]) -> str:
    if not entries:
        return "{}\n"
    return "".join(f"{_key(key)}: {_json(entries[key])}\n" for key in sorted(entries))


def _leaves(leaves: Mapping[FieldPath, Json]) -> dict[str, Json]:
    return {render_path(path): value for path, value in leaves.items()}


def _atomic(path: Path, text: str) -> bool:
    if path.exists() and path.read_text(encoding="utf-8") == text:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.replace(name, path)  # noqa: PTH105  # atomic swap, patched in tests
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise
    return True


def _read[V](path: Path, root: Path, build: Callable[[dict[str, Json]], V]) -> V:
    shown = path.relative_to(root)
    try:
        data = load_yaml(path.read_text(encoding="utf-8"), PurePosixPath(shown))
    except DocumentError as error:
        raise StateError(str(error)) from error
    try:
        return build(_lines(data))
    except (ValueError, TypeError, KeyError) as error:
        raise StateError(f"{shown}: {error}") from error


def _lines(data: Json) -> dict[str, Json]:
    if not is_dict(data):
        raise ValueError("expected one 'name: value' line per entry")
    return data


def _paths(data: Mapping[str, Json]) -> dict[FieldPath, Json]:
    return {parse_path(text): value for text, value in data.items()}


def _sending(data: dict[str, Json]) -> Sending:
    fields, leaves = data["fields"], data["leaves"]
    if not is_list(fields) or not is_dict(leaves):
        raise ValueError("expected fields and leaves")
    return Sending(
        frozenset(parse_path(cast("str", text)) for text in fields), _paths(leaves)
    )


def _sending_text(sending: Sending) -> str:
    fields = sorted(render_path(path) for path in sending.fields)
    leaves = _leaves(sending.leaves)
    return f"fields: {_json(cast('Json', fields))}\nleaves: {_json(leaves)}\n"


def _ids(data: dict[str, Json]) -> dict[ResourceKey, int | None]:
    lines: dict[ResourceKey, int | None] = {}
    for label, value in data.items():
        kind, _, name = label.partition(" ")
        known = _KINDS.get(kind)
        if known is None:
            raise ValueError(f"unknown kind {kind!r}")
        if value != "pending" and (not isinstance(value, int) or value is True):
            raise ValueError(f"expected an ID or pending for {label!r}")
        lines[ResourceKey(known, name)] = (
            None if value == "pending" else cast("int", value)
        )
    return lines


@final
class FolderStore:
    """The `StateStore` kept as files under `root / target`."""

    def __init__(self, root: Path, target: str) -> None:
        """Keep the state of *target* under *root*."""
        self._root = root
        self._home = root / target
        self._lines: dict[ResourceKey, int | None] | None = None
        self._changed = False

    @property
    def changed(self) -> bool:
        """Whether any write changed a byte."""
        return self._changed

    def _write(self, path: Path, text: str) -> None:
        self._changed = _atomic(path, text) or self._changed

    def _drop(self, *paths: Path) -> None:
        for path in paths:
            if path.exists():
                path.unlink()
                self._changed = True

    def _file(self, part: str, key: ResourceKey, suffix: str = "") -> Path:
        return self._home / part / folder_of(key.kind) / f"{key.name}{suffix}.yaml"

    def _read_ids(self) -> dict[ResourceKey, int | None]:
        path = self._home / "ids.yaml"
        return _read(path, self._root, _ids) if path.exists() else {}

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
            f"{_key(f'{key.kind} {key.name}')}: "
            f"{'pending' if lines[key] is None else lines[key]}\n"
            for key in sorted(lines, key=resource_order)
        )
        self._write(path, text)

    def load(self) -> State:
        """The stored state, or `EMPTY`."""
        if not self._home.is_dir():
            return EMPTY
        applied = self._home / "applied.yaml"
        commit = (
            _read(applied, self._root, lambda data: str(data["commit"]))
            if applied.exists()
            else None
        )
        lines = self._read_ids()
        self._lines = dict(lines)
        return State(
            commit,
            {key: vco_id for key, vco_id in lines.items() if vco_id is not None},
            frozenset(key for key, vco_id in lines.items() if vco_id is None),
            self._read_resources(),
            self._read_building(),
        )

    def _files(self, part: str) -> dict[ResourceKey, list[Path]]:
        found: dict[ResourceKey, list[Path]] = {}
        for kind in RESOURCES:
            for path in sorted((self._home / part / folder_of(kind)).glob("*.yaml")):
                name = path.name.removesuffix(".yaml").removesuffix(_SENDING)
                found.setdefault(ResourceKey(kind, name), []).append(path)
        return found

    def _read_resources(self) -> dict[ResourceKey, Flat]:
        return {
            key: Flat(_read(path, self._root, _paths), frozenset())
            for key, (path, *_) in self._files("resources").items()
        }

    def _read_building(self) -> dict[ResourceKey, Building]:
        built: dict[ResourceKey, Building] = {}
        for key, paths in self._files("building").items():
            reading: dict[FieldPath, Json] = {}
            sending = None
            for path in paths:
                if path.name.endswith(f"{_SENDING}.yaml"):
                    sending = _read(path, self._root, _sending)
                else:
                    reading = _read(path, self._root, _paths)
            built[key] = Building(reading, sending)
        return built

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
        self._write(self._file("resources", key), _dump(_leaves(flat.leaves)))

    def drop_resource(self, key: ResourceKey) -> None:
        """Remove *key*'s state."""
        self._drop(self._file("resources", key))

    def write_building(self, key: ResourceKey, building: Building) -> None:
        """Replace *key*'s building files."""
        self._write(self._file("building", key), _dump(_leaves(building.reading)))
        sending = self._file("building", key, _SENDING)
        if building.sending is None:
            self._drop(sending)
        else:
            self._write(sending, _sending_text(building.sending))

    def drop_building(self, key: ResourceKey) -> None:
        """Remove *key*'s building files."""
        self._drop(self._file("building", key), self._file("building", key, _SENDING))

    def set_applied(self, commit: str) -> None:
        """Record the commit last applied."""
        self._write(self._home / "applied.yaml", f"commit: {json.dumps(commit)}\n")
